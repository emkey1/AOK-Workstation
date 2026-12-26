// fanotify's own two calls and its descriptor: what is refused and with which
// error, marks added to and taken from, what is ignored, questions asked before
// a file is opened, read or run, the queue's limit, and what an event's
// descriptor is of when its file has moved or gone. Every answer here is
// Linux 6.18's. What is told of each thing done to a file is fanotify_events.c.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define CLASS_CONTENT 4
#define CLASS_PRE 8
#define NONBLOCK 2
#define FIDS 0x200
#define DFIDS 0x400
#define NAMES 0x800
#define TARGETS 0x1000
#define PIDFDS 0x80
#define TIDS 0x100
#define FD_ERRORS 0x2000

#define ADD 1
#define REMOVE 2
#define DONT_FOLLOW 4
#define ONLYDIR 8
#define MOUNTS 0x10
#define IGNORED 0x20
#define SURV 0x40
#define FLUSH 0x80
#define FILESYSTEM 0x100
#define EVICTABLE 0x200
#define IGNORE 0x400

#define ACCESS 1u
#define MODIFY 2u
#define ATTRIB 4u
#define CLOSE_WRITE 8u
#define CLOSE_READ 0x10u
#define OPEN 0x20u
#define CREATE 0x100u
#define DELETED 0x200u
#define DELETE_SELF 0x400u
#define OPEN_EXEC 0x1000u
#define OVERFLOWED 0x4000u
#define OPEN_PERM 0x10000u
#define ACCESS_PERM 0x20000u
#define EXEC_PERM 0x40000u
#define ON_CHILD 0x08000000u
#define RENAMES 0x10000000u
#define ONDIR 0x40000000u

#define ALLOW 1u
#define DENY 2u

struct event { uint32_t len; uint8_t vers, pad; uint16_t meta; uint64_t mask; int32_t fd, pid; } __attribute__((packed));

static int fails;
#define CHECK(ok, ...) do { if (!(ok)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

// A call's value, or minus its errno.
static int res(long r) { return r < 0 ? -errno : (int) r; }
#define IS(call, want) do { int got_ = res(call); int want_ = (want); \
    CHECK(got_ == want_, "%s: %d (%s), not %d", #call, got_, got_ < 0 ? strerror(-got_) : "", want_); } while (0)

static int init(unsigned flags, unsigned event_flags) {
    return (int) syscall(SYS_fanotify_init, flags, event_flags);
}
static long markat(int g, unsigned flags, uint64_t mask, int at, const char *path) {
#if __SIZEOF_LONG__ == 4
    return syscall(SYS_fanotify_mark, g, flags, (unsigned) mask, (unsigned) (mask >> 32), at, path);
#else
    return syscall(SYS_fanotify_mark, g, flags, mask, at, path);
#endif
}
static long mark(int g, unsigned flags, uint64_t mask, const char *path) {
    return markat(g, flags, mask, AT_FDCWD, path);
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text), "%s: %s", path, strerror(errno));
    close(fd);
}
static void touch(const char *path) {
    int fd = open(path, O_RDONLY);
    char c;
    CHECK(fd >= 0 && read(fd, &c, 1) == 1, "%s: %s", path, strerror(errno));
    close(fd);
}

// Every event there is, as one mask; and the last of them.
static struct event last;
static unsigned hear(int g) {
    static char buf[1 << 16] __attribute__((aligned(8)));
    unsigned all = 0;
    ssize_t n;
    while ((n = read(g, buf, sizeof(buf))) > 0) {
        for (ssize_t at = 0; at < n; at += last.len) {
            memcpy(&last, buf + at, sizeof(last));
            all |= (unsigned) last.mask;
            if (last.fd >= 0)
                close(last.fd);
        }
    }
    CHECK(errno == EAGAIN, "read: %s", strerror(errno));
    return all;
}
#define HEARD(g, want) do { unsigned got_ = hear(g); unsigned want_ = (want); \
    CHECK(got_ == want_, "heard %#x, not %#x", got_, want_); } while (0)

static void lines_of(int fd, char *out, size_t size) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    int info = open(path, O_RDONLY);
    ssize_t n = read(info, out, size - 1);
    out[n < 0 ? 0 : n] = '\0';
    close(info);
}
static int marks_of(int fd) {
    static char text[8192];
    lines_of(fd, text, sizeof(text));
    int n = -1;
    for (char *at = text; (at = strstr(at, "fanotify ")) != NULL; at++)
        n++;
    return n;
}

static void test_init(void) {
    static const unsigned good[] = {0, 1, 2, 3, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x600, 0xc00, 0xe00, 0x1e00, 0x2000};
    static const unsigned bad[] = {0xc, 0x800, 0x1000, 0x8000, 0x204, 0x208, 0x404, 0x180, 0x1c00, 0xa00, 0x80000000};
    for (unsigned i = 0; i < sizeof(good) / sizeof(*good); i++) {
        int g = init(good[i], O_RDONLY);
        CHECK(g >= 0, "fanotify_init(%#x): %s", good[i], strerror(errno));
        CHECK(!!(fcntl(g, F_GETFD) & FD_CLOEXEC) == !!(good[i] & 1), "%#x: close on exec", good[i]);
        CHECK((fcntl(g, F_GETFL) & (O_NONBLOCK | O_ACCMODE)) == (O_RDWR | (good[i] & 2 ? O_NONBLOCK : 0)),
                "%#x: flags %#x", good[i], fcntl(g, F_GETFL));
        close(g);
    }
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++)
        CHECK(res(init(bad[i], O_RDONLY)) == -EINVAL, "fanotify_init(%#x) was let be", bad[i]);
    IS(init(0, 3), -EINVAL);
    IS(init(0, O_CREAT), -EINVAL);
    IS(init(0, O_DIRECTORY), -EINVAL);
    int g = init(0, O_RDWR | O_APPEND | O_NONBLOCK | O_SYNC | O_NOATIME | O_CLOEXEC | O_LARGEFILE);
    CHECK(g >= 0, "event flags: %s", strerror(errno));
    close(g);
    // One user has 128 at most. (Other tests may have some, so 128 or fewer.)
    static int many[129];
    int n = 0;
    while (n < 129 && (many[n] = init(0, 0)) >= 0)
        n++;
    CHECK(n <= 128 && n > 100 && errno == EMFILE, "%d groups, then %s", n, strerror(errno));
    while (n > 0)
        close(many[--n]);
}

static void test_mark_errors(void) {
    int g = init(NONBLOCK, 0), content = init(NONBLOCK | CLASS_CONTENT, 0), fid = init(NONBLOCK | FIDS, 0),
        dfid = init(NONBLOCK | DFIDS, 0), names = init(NONBLOCK | DFIDS | NAMES, 0),
        target = init(NONBLOCK | FIDS | DFIDS | NAMES | TARGETS, 0);
    int e = eventfd(0, 0);
    IS(mark(-1, ADD, OPEN, "f"), -EBADF);
    IS(mark(e, ADD, OPEN, "f"), -EINVAL);
    IS(mark(g, 0, OPEN, "f"), -EINVAL);
    IS(mark(g, ADD | REMOVE, OPEN, "f"), -EINVAL);
    IS(mark(g, ADD | 0x800, OPEN, "f"), -EINVAL);
    IS(mark(g, ADD, 0, "f"), -EINVAL);
    IS(mark(g, REMOVE, 0, "f"), -EINVAL);
    IS(mark(g, ADD, OPEN | 1ull << 32, "f"), -EINVAL);
    IS(mark(g, ADD | MOUNTS | FILESYSTEM, OPEN, "f"), -EINVAL);
    IS(mark(g, FLUSH | ONLYDIR, 0, "f"), -EINVAL);
    IS(mark(g, ADD | IGNORED | IGNORE, OPEN, "f"), -EINVAL);
    IS(mark(g, ADD, OPEN, "none"), -ENOENT);
    IS(mark(g, ADD, OPEN, ""), -ENOENT);
    IS(mark(g, ADD, OPEN, "f/x"), -ENOTDIR);
    IS(mark(g, ADD, OPEN, NULL), -EBADF);
    IS(markat(g, ADD, OPEN, 999, "f"), -EBADF);
    IS(markat(g, ADD, OPEN, 999, NULL), -EBADF);
    IS(mark(g, ADD, OPEN, (void *) 1), -EFAULT);
    IS(mark(g, ADD | ONLYDIR, OPEN, "f"), -ENOTDIR);
    IS(mark(g, ADD | ONLYDIR, OPEN, "d"), 0);
    IS(mark(g, ADD | MOUNTS | EVICTABLE, OPEN, "."), -EINVAL);

    // What each kind of group can be told.
    static const unsigned for_fids[] = {ATTRIB, 0x40, 0x80, CREATE, DELETED, DELETE_SELF, 0x800};
    for (unsigned i = 0; i < sizeof(for_fids) / sizeof(*for_fids); i++) {
        CHECK(res(mark(g, ADD, for_fids[i], ".")) == -EINVAL, "%#x without FIDs", for_fids[i]);
        CHECK(res(mark(fid, ADD, for_fids[i], ".")) == 0, "%#x with FIDs", for_fids[i]);
        CHECK(res(mark(fid, ADD | MOUNTS, for_fids[i], ".")) == -EINVAL, "%#x on a mount", for_fids[i]);
        CHECK(res(mark(fid, ADD | FILESYSTEM, for_fids[i], ".")) == 0, "%#x on a filesystem", for_fids[i]);
    }
    IS(mark(g, ADD, OPEN_PERM, "f"), -EINVAL);
    IS(mark(fid, ADD, OPEN_PERM, "f"), -EINVAL);
    IS(mark(content, ADD, OPEN_PERM | ACCESS_PERM | EXEC_PERM, "f"), 0);
    IS(mark(content, ADD, OPEN_PERM, "/proc/self/maps"), -EINVAL);
    IS(mark(content, ADD | MOUNTS, OPEN_PERM, "/proc"), -EINVAL);
    IS(mark(g, ADD, OPEN, "/proc/self/maps"), 0);
    IS(mark(g, ADD | MOUNTS, OPEN, "/proc"), 0);
    IS(mark(fid, ADD, OPEN, "/proc/version"), 0);
    IS(mark(fid, ADD | FILESYSTEM, OPEN, "/proc"), -EOPNOTSUPP);
    IS(mark(g, ADD, 0x8000, "f"), -EINVAL);
    IS(mark(fid, ADD, 0x8000, "f"), -EINVAL);
    IS(mark(fid, ADD, RENAMES, "."), -EINVAL);
    IS(mark(dfid, ADD, RENAMES, "."), -EINVAL);
    IS(mark(names, ADD, RENAMES, "."), 0);
    IS(mark(names, ADD, RENAMES, "f"), -ENOTDIR);
    // What only a directory has: strict for the newer kinds alone.
    IS(mark(fid, ADD, CREATE, "f"), 0);
    IS(mark(names, ADD, CREATE | ONDIR, "f"), 0);
    IS(mark(target, ADD, CREATE, "f"), -ENOTDIR);
    IS(mark(target, ADD, OPEN | ONDIR, "f"), -ENOTDIR);
    IS(mark(target, ADD, OPEN, "f"), 0);
    close(g); close(content); close(fid); close(dfid); close(names); close(target); close(e);

    // A link itself, and a directory by its descriptor.
    g = init(NONBLOCK | FIDS, 0);
    CHECK(symlink("f", "link") == 0, "symlink: %s", strerror(errno));
    IS(mark(g, ADD | DONT_FOLLOW, OPEN, "link"), 0);
    touch("link");
    HEARD(g, 0);
    IS(mark(g, ADD, OPEN, "link"), 0);
    touch("link");
    HEARD(g, OPEN);
    unlink("link");
    int d = open("d", O_RDONLY);
    IS(markat(g, ADD, OPEN | ON_CHILD, d, NULL), 0);
    IS(markat(g, ADD, OPEN | ON_CHILD, d, "x"), 0);
    close(d);
    touch("d/x");
    HEARD(g, OPEN);
    close(g);
}

static void test_marks(void) {
    int g = init(NONBLOCK, 0);
    IS(mark(g, REMOVE, OPEN, "f"), -ENOENT);
    IS(mark(g, ADD, OPEN, "f"), 0);
    IS(mark(g, ADD, CLOSE_READ, "f"), 0);
    CHECK(marks_of(g) == 1, "%d marks", marks_of(g));
    touch("f");
    HEARD(g, OPEN | CLOSE_READ);
    IS(mark(g, REMOVE, OPEN | ACCESS, "f"), 0);
    touch("f");
    HEARD(g, CLOSE_READ);
    IS(mark(g, REMOVE, CLOSE_READ, "f"), 0);
    IS(mark(g, REMOVE, CLOSE_READ, "f"), -ENOENT);
    CHECK(marks_of(g) == 0, "%d marks", marks_of(g));
    // ONDIR alone keeps a mark.
    IS(mark(g, ADD, OPEN | ONDIR, "d"), 0);
    IS(mark(g, REMOVE, OPEN, "d"), 0);
    IS(mark(g, REMOVE, OPEN, "d"), 0);
    IS(mark(g, REMOVE, ONDIR, "d"), 0);
    IS(mark(g, REMOVE, ONDIR, "d"), -ENOENT);
    // A flush is of one kind.
    IS(mark(g, ADD, OPEN, "f"), 0);
    IS(mark(g, ADD, OPEN, "d/x"), 0);
    IS(mark(g, ADD | MOUNTS, OPEN, "."), 0);
    IS(mark(g, ADD | FILESYSTEM, OPEN, "."), 0);
    CHECK(marks_of(g) == 4, "%d marks", marks_of(g));
    IS(mark(g, FLUSH, 0, "none"), 0);
    CHECK(marks_of(g) == 2, "%d marks", marks_of(g));
    IS(mark(g, FLUSH | MOUNTS, 0, NULL), 0);
    CHECK(marks_of(g) == 1, "%d marks", marks_of(g));
    IS(mark(g, FLUSH | FILESYSTEM, 0, "/"), 0);
    CHECK(marks_of(g) == 0, "%d marks", marks_of(g));
    // Evictable, and then not; never the other way.
    IS(mark(g, ADD | EVICTABLE, OPEN, "f"), 0);
    IS(mark(g, ADD | EVICTABLE, OPEN, "f"), 0);
    IS(mark(g, ADD, OPEN, "f"), 0);
    IS(mark(g, ADD | EVICTABLE, OPEN, "f"), -EEXIST);
    close(g);

    // A mark goes with its file, and one on a file that is another's now is not it.
    g = init(NONBLOCK | FIDS, 0);
    put("gone", "x");
    IS(mark(g, ADD, OPEN | DELETE_SELF, "gone"), 0);
    unlink("gone");
    HEARD(g, DELETE_SELF);
    CHECK(marks_of(g) == 0, "%d marks", marks_of(g));
    put("gone", "x");
    HEARD(g, 0);
    unlink("gone");
    close(g);
}

static void test_ignored(void) {
    int g = init(NONBLOCK, 0);
    IS(mark(g, ADD, OPEN | CLOSE_READ | MODIFY | ON_CHILD, "."), 0);
    IS(mark(g, ADD | IGNORED, OPEN | CLOSE_READ, "f"), 0);
    touch("f");
    HEARD(g, 0);
    touch("g");
    HEARD(g, OPEN | CLOSE_READ);
    // Until it is changed, if it is not said to last longer.
    put("f", "0123456789");
    HEARD(g, MODIFY);
    touch("f");
    HEARD(g, OPEN | CLOSE_READ);
    IS(mark(g, REMOVE | IGNORED, OPEN | CLOSE_READ, "f"), 0);
    IS(mark(g, REMOVE | IGNORED, OPEN | CLOSE_READ, "f"), -ENOENT);
    IS(mark(g, ADD | IGNORED | SURV, OPEN | CLOSE_READ, "f"), 0);
    put("f", "0123456789");
    HEARD(g, MODIFY);
    touch("f");
    HEARD(g, 0);
    IS(mark(g, REMOVE | IGNORED, OPEN | CLOSE_READ, "f"), 0);
    // The newer form, which heeds the flags of its mask.
    IS(mark(g, ADD | IGNORE, OPEN, "d"), -EISDIR);
    IS(mark(g, ADD | IGNORE | MOUNTS, OPEN, "."), -EINVAL);
    IS(mark(g, ADD | IGNORE | SURV, OPEN | ON_CHILD, "f"), -ENOTDIR);
    IS(mark(g, ADD | IGNORE | SURV, OPEN | ON_CHILD, "."), 0);
    IS(mark(g, ADD | IGNORED | SURV, OPEN, "."), -EEXIST);
    IS(mark(g, ADD | IGNORE, OPEN, "."), -EISDIR);
    touch("f");
    HEARD(g, CLOSE_READ);
    IS(mark(g, REMOVE | IGNORE, OPEN | ON_CHILD, "."), 0);
    touch("f");
    HEARD(g, OPEN | CLOSE_READ);
    close(g);
}

// Marks on mounts: what is done through another is not told.
static void test_mounts(void) {
    CHECK(mkdir("bound", 0755) == 0 && mount("d", "bound", NULL, MS_BIND, NULL) == 0, "bind: %s", strerror(errno));
    int all = init(NONBLOCK, 0), whole = init(NONBLOCK, 0);
    IS(mark(all, ADD | MOUNTS, OPEN, "bound"), 0);
    IS(mark(whole, ADD | FILESYSTEM, OPEN, "bound"), 0);
    touch("d/x");
    HEARD(all, 0);
    HEARD(whole, OPEN);
    touch("bound/x");
    struct event e;
    char link[64], path[PATH_MAX] = "", here[PATH_MAX], want[PATH_MAX + 16];
    CHECK(read(all, &e, sizeof(e)) == sizeof(e) && e.mask == OPEN, "no event through the mount");
    snprintf(link, sizeof(link), "/proc/self/fd/%d", e.fd);
    CHECK(readlink(link, path, sizeof(path) - 1) > 0 && getcwd(here, sizeof(here)) != NULL, "readlink: %s", strerror(errno));
    snprintf(want, sizeof(want), "%s/bound/x", here);
    CHECK(strcmp(path, want) == 0, "the event is of %s, not %s", path, want);
    close(e.fd);
    HEARD(whole, OPEN);
    // The mount goes with its mark, which does not keep it.
    CHECK(umount("bound") == 0, "umount: %s", strerror(errno));
    CHECK(marks_of(all) == 0, "%d marks", marks_of(all));
    CHECK(marks_of(whole) == 1, "%d marks", marks_of(whole));
    CHECK(mount("fan2", "bound", "tmpfs", 0, NULL) == 0, "mount: %s", strerror(errno));
    put("bound/y", "y");
    IS(mark(all, ADD, OPEN, "bound/y"), 0);
    IS(mark(all, ADD | FILESYSTEM, OPEN, "bound"), 0);
    CHECK(umount("bound") == 0, "umount: %s", strerror(errno));
    CHECK(marks_of(all) == 0, "%d marks", marks_of(all));
    rmdir("bound");
    close(all);
    close(whole);
}

static void test_descriptor(void) {
    int g = init(NONBLOCK, O_RDONLY);
    char buf[256], text[4096];
    struct event e;
    int n = -1;
    struct pollfd p = {.fd = g, .events = POLLIN | POLLOUT};
    IS(read(g, buf, sizeof(buf)), -EAGAIN);
    CHECK(poll(&p, 1, 0) == 0, "poll of an empty group: %#x", p.revents);
    IS(mark(g, ADD, OPEN | CLOSE_READ, "f"), 0);
    IS(mark(g, ADD, OPEN, "g"), 0);
    touch("f");
    touch("g");
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN, "poll: %#x", p.revents);
    CHECK(ioctl(g, FIONREAD, &n) == 0 && n == 48, "FIONREAD: %d", n);
    IS(read(g, buf, 23), -EINVAL);
    IS(pread(g, buf, sizeof(buf), 0), -ESPIPE);
    IS(lseek(g, 5, SEEK_SET), 0);
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", g);
    ssize_t len = readlink(link, text, sizeof(text) - 1);
    text[len < 0 ? 0 : len] = '\0';
    CHECK(strcmp(text, "anon_inode:[fanotify]") == 0, "its name is %s", text);
    // As many as fit, whole.
    CHECK(read(g, buf, 47) == 24, "read of one");
    memcpy(&e, buf, sizeof(e));
    CHECK(e.mask == (OPEN | CLOSE_READ) && e.pid == getpid() && e.vers == 3 && e.meta == 24 && e.len == 24, "event %#llx", (unsigned long long) e.mask);
    // Its descriptor is a plain one, whose use is told to no one.
    CHECK(fcntl(e.fd, F_GETFD) == 0 && (fcntl(e.fd, F_GETFL) & (O_ACCMODE | O_NONBLOCK)) == O_RDONLY, "flags %#x", fcntl(e.fd, F_GETFL));
    CHECK(read(e.fd, buf, 4) == 4 && memcmp(buf, "0123", 4) == 0, "what it reads");
    close(e.fd);
    CHECK(read(g, buf, sizeof(buf)) == 24, "read of the other");
    memcpy(&e, buf, sizeof(e));
    close(e.fd);
    HEARD(g, 0);
    close(g);

    // The event's own flags; and one that cannot be had.
    g = init(NONBLOCK, O_RDWR | O_CLOEXEC | O_APPEND);
    IS(mark(g, ADD, OPEN, "f"), 0);
    touch("f");
    CHECK(read(g, &e, sizeof(e)) == sizeof(e) && fcntl(e.fd, F_GETFD) == FD_CLOEXEC &&
            (fcntl(e.fd, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_RDWR | O_APPEND), "its flags: %#x", fcntl(e.fd, F_GETFL));
    close(e.fd);
    close(g);

    // A descriptor for the file, whatever its name is by then.
    g = init(NONBLOCK, O_RDONLY);
    put("a", "one");
    IS(mark(g, ADD, OPEN, "a"), 0);
    touch("a");
    CHECK(rename("a", "b") == 0, "rename: %s", strerror(errno));
    put("a", "two");
    memset(buf, 0, sizeof(buf));
    CHECK(read(g, &e, sizeof(e)) == sizeof(e) && read(e.fd, buf, 8) == 3 && strcmp(buf, "one") == 0, "the renamed file reads \"%s\"", buf);
    close(e.fd);
    touch("b");
    CHECK(unlink("b") == 0, "unlink: %s", strerror(errno));
    memset(buf, 0, sizeof(buf));
    CHECK(read(g, &e, sizeof(e)) == sizeof(e) && read(e.fd, buf, 8) == 3 && strcmp(buf, "one") == 0, "the deleted file reads \"%s\"", buf);
    struct stat s;
    CHECK(fstat(e.fd, &s) == 0 && s.st_nlink == 0, "%d links", (int) s.st_nlink);
    close(e.fd);
    // Replaced, with an event waiting.
    put("b", "three");
    IS(mark(g, ADD, OPEN, "b"), 0);
    touch("b");
    CHECK(rename("a", "b") == 0, "rename: %s", strerror(errno));
    memset(buf, 0, sizeof(buf));
    CHECK(read(g, &e, sizeof(e)) == sizeof(e) && read(e.fd, buf, 8) == 5 && strcmp(buf, "three") == 0, "the replaced file reads \"%s\"", buf);
    close(e.fd);
    unlink("b");
    close(g);

    // What /proc says of its marks.
    g = init(NONBLOCK | FIDS | DFIDS, O_RDONLY);
    IS(mark(g, ADD, OPEN | ONDIR, "d"), 0);
    IS(mark(g, ADD | IGNORED | SURV, OPEN, "f"), 0);
    IS(mark(g, ADD | FILESYSTEM, CLOSE_READ, "."), 0);
    lines_of(g, text, sizeof(text));
    char want[1024], *at = strstr(text, "fanotify flags:");
    struct { unsigned bytes; int type; unsigned char id[128]; } hd = {.bytes = 128}, hf = {.bytes = 128};
    int mount;
    CHECK(syscall(SYS_name_to_handle_at, AT_FDCWD, "d", &hd, &mount, 0) == 0 &&
            syscall(SYS_name_to_handle_at, AT_FDCWD, "f", &hf, &mount, 0) == 0, "handles: %s", strerror(errno));
    struct stat d, f;
    stat("d", &d);
    stat("f", &f);
    char idd[260] = "", idf[260] = "";
    for (unsigned i = 0; i < hd.bytes; i++)
        sprintf(idd + 2 * i, "%02x", hd.id[i]);
    for (unsigned i = 0; i < hf.bytes; i++)
        sprintf(idf + 2 * i, "%02x", hf.id[i]);
    unsigned dev = (unsigned) (major(d.st_dev) << 20 | minor(d.st_dev));
    snprintf(want, sizeof(want), "fanotify sdev:%x mflags:0 mask:8000010 ignored_mask:0\n"
            "fanotify ino:%llx sdev:%x mflags:40 mask:0 ignored_mask:20 fhandle-bytes:%x fhandle-type:%x f_handle:%s\n"
            "fanotify ino:%llx sdev:%x mflags:0 mask:40000020 ignored_mask:0 fhandle-bytes:%x fhandle-type:%x f_handle:%s\n",
            dev, (unsigned long long) f.st_ino, dev, hf.bytes, (unsigned) hf.type, idf,
            (unsigned long long) d.st_ino, dev, hd.bytes, (unsigned) hd.type, idd);
    CHECK(at != NULL && strncmp(at, "fanotify flags:602 event-flags:", 31) == 0, "fdinfo: %s", text);
    at = at != NULL ? strchr(at, '\n') : NULL;
    CHECK(at != NULL && strcmp(at + 1, want) == 0, "fdinfo:\n%s FAIL not\n%s", at != NULL ? at + 1 : "", want);
    close(g);

    // No position in these either: pread of one used to end AOK.
    int in = inotify_init1(IN_NONBLOCK), ev = eventfd(1, EFD_NONBLOCK);
    IS(pread(in, buf, sizeof(buf), 0), -ESPIPE);
    IS(pread(ev, buf, 8, 0), -ESPIPE);
    IS(pwrite(ev, buf, 8, 0), -ESPIPE);
    close(in);
    close(ev);
}

// The records of a pidfd group, and of a thread's.
static void test_who(void) {
    int g = init(NONBLOCK | PIDFDS, O_RDONLY);
    struct { struct event e; uint8_t type, pad; uint16_t len; int32_t pidfd; } __attribute__((packed)) r;
    IS(mark(g, ADD, OPEN, "f"), 0);
    pid_t child = fork();
    if (child == 0) {
        close(open("f", O_RDONLY));
        pause();
    }
    struct pollfd p = {.fd = g, .events = POLLIN};
    CHECK(poll(&p, 1, 5000) == 1, "nothing from the child");
    CHECK(read(g, &r, sizeof(r)) == sizeof(r) && r.e.len == 32 && r.e.pid == child && r.type == 4 && r.len == 8, "record type %d, %d", r.type, r.len);
    CHECK(syscall(SYS_pidfd_send_signal, r.pidfd, SIGKILL, NULL, 0) == 0, "its pidfd: %s", strerror(errno));
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status), "the child: %#x", status);
    close(r.pidfd);
    close(r.e.fd);
    // Gone before the event is read.
    child = fork();
    if (child == 0) {
        close(open("f", O_RDONLY));
        _exit(0);
    }
    waitpid(child, NULL, 0);
    CHECK(read(g, &r, sizeof(r)) == sizeof(r) && r.pidfd == -1, "a pidfd %d of one that is gone", r.pidfd);
    close(r.e.fd);
    close(g);
}

static void *toucher(void *arg) {
    *(int *) arg = (int) syscall(SYS_gettid);
    touch("f");
    return NULL;
}
static void test_thread(void) {
    int g = init(NONBLOCK | TIDS, O_RDONLY), tid = 0;
    struct event e;
    IS(mark(g, ADD, OPEN, "f"), 0);
    pthread_t t;
    pthread_create(&t, NULL, toucher, &tid);
    pthread_join(t, NULL);
    CHECK(read(g, &e, sizeof(e)) == sizeof(e) && e.pid == tid, "pid %d, not %d", e.pid, tid);
    close(e.fd);
    close(g);
}

// ---- questions ----

static int asked = -1; // the group, which the asker is not to hold too
static int asker(void (*what)(void)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        close(asked);
        what();
        _exit(0);
    }
    return child;
}
static int outcome(pid_t child) {
    int status;
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
}
#define ENDED(child, want) do { int got_ = outcome(child); CHECK(got_ == (want), "ended with %d, not %d", got_, want); } while (0)
static struct event question(int g, unsigned mask) {
    struct event e = {.fd = -1};
    struct pollfd p = {.fd = g, .events = POLLIN};
    CHECK(poll(&p, 1, 5000) == 1, "no question");
    CHECK(read(g, &e, sizeof(e)) == sizeof(e) && e.mask == mask, "question %#llx, not %#x", (unsigned long long) e.mask, mask);
    return e;
}
static void answer(int g, struct event e, unsigned response) {
    struct { int32_t fd; uint32_t response; } a = {e.fd, response};
    CHECK(write(g, &a, sizeof(a)) == sizeof(a), "answer %#x: %s", response, strerror(errno));
    close(e.fd);
}

static void opens(void) { _exit(open("f", O_RDONLY) < 0 ? errno : 0); }
static void empties(void) { _exit(open("f", O_WRONLY | O_TRUNC) < 0 ? errno : 0); }
static void creates(void) { _exit(open("new", O_CREAT | O_EXCL | O_WRONLY, 0644) < 0 ? errno : 0); }
static void lists(void) {
    char buf[512];
    int fd = open("d", O_RDONLY);
    _exit(syscall(SYS_getdents64, fd, buf, sizeof(buf)) < 0 ? errno : 0);
}
static int held_open;
static void reads(void) { char c; _exit(read(held_open, &c, 1) < 0 ? errno : 0); }
static void preads(void) { char c; _exit(pread(held_open, &c, 1, 0) < 0 ? errno : 0); }
static void runs(void) { execl("./true", "true", (char *) NULL); _exit(errno); }
static void on_signal(int sig) { (void) sig; }
static void opens_signalled(void) {
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGUSR1, &sa, NULL);
    _exit(open("f", O_RDONLY) < 0 ? errno : 0);
}

static void test_questions(unsigned class) {
    int g = asked = init(NONBLOCK | class, O_RDONLY);
    struct event e;
    IS(mark(g, ADD, OPEN_PERM, "f"), 0);
    pid_t child = asker(opens);
    e = question(g, OPEN_PERM);
    CHECK(e.pid == child, "asked by %d, not %d", e.pid, child);
    // No answer to another question, nor one that is none.
    struct { int32_t fd; uint32_t response; } a = {e.fd + 50, ALLOW};
    IS(write(g, &a, sizeof(a)), -ENOENT);
    a.fd = -1;
    IS(write(g, &a, sizeof(a)), -EINVAL);
    a.fd = e.fd;
    a.response = 0;
    IS(write(g, &a, sizeof(a)), -EINVAL);
    a.response = ALLOW | DENY;
    IS(write(g, &a, sizeof(a)), -EINVAL);
    a.response = ALLOW | 0x10;
    IS(write(g, &a, sizeof(a)), -EINVAL);
    IS(write(g, &a, 4), -EINVAL);
    answer(g, e, ALLOW);
    CHECK(outcome(child) == 0, "allowed");
    child = asker(opens);
    answer(g, question(g, OPEN_PERM), DENY);
    ENDED(child, EPERM);
    // Another error, which only the class that comes first may choose.
    child = asker(opens);
    e = question(g, OPEN_PERM);
    a.fd = e.fd;
    a.response = DENY | (unsigned) EBUSY << 24;
    if (class == CLASS_PRE) {
        answer(g, e, a.response);
        ENDED(child, EBUSY);
    } else {
        IS(write(g, &a, sizeof(a)), -EINVAL);
        answer(g, e, DENY);
        ENDED(child, EPERM);
    }

    // Refused, it is not emptied; nor is it before the answer.
    struct stat s;
    child = asker(empties);
    e = question(g, OPEN_PERM);
    stat("f", &s);
    CHECK(s.st_size == 10, "%d bytes while it is asked", (int) s.st_size);
    answer(g, e, DENY);
    ENDED(child, EPERM);
    stat("f", &s);
    CHECK(s.st_size == 10, "%d bytes after a refusal", (int) s.st_size);
    child = asker(empties);
    answer(g, question(g, OPEN_PERM), ALLOW);
    ENDED(child, 0);
    stat("f", &s);
    CHECK(s.st_size == 0, "%d bytes after O_TRUNC", (int) s.st_size);
    put("g", "0123456789");
    CHECK(rename("g", "f") == 0, "rename: %s", strerror(errno));
    put("g", "0123456789");
    IS(mark(g, ADD, OPEN_PERM, "f"), 0);

    // A signal does not end the wait, and one that kills does.
    child = asker(opens_signalled);
    e = question(g, OPEN_PERM);
    kill(child, SIGUSR1);
    usleep(50000);
    CHECK(waitpid(child, NULL, WNOHANG) == 0, "a signal ended the wait");
    answer(g, e, ALLOW);
    ENDED(child, 0);
    child = asker(opens);
    e = question(g, OPEN_PERM);
    kill(child, SIGKILL);
    ENDED(child, -SIGKILL);
    a.fd = e.fd;
    a.response = ALLOW;
    IS(write(g, &a, sizeof(a)), 8);
    IS(write(g, &a, sizeof(a)), -ENOENT);
    close(e.fd);
    // Killed before it was even read.
    child = asker(opens);
    struct pollfd p = {.fd = g, .events = POLLIN};
    CHECK(poll(&p, 1, 5000) == 1, "no question");
    kill(child, SIGKILL);
    ENDED(child, -SIGKILL);
    HEARD(g, 0);
    IS(mark(g, FLUSH, 0, "."), 0);

    // Reads, one question each; a directory's too.
    IS(mark(g, ADD, ACCESS_PERM, "f"), 0);
    held_open = open("f", O_RDONLY);
    child = asker(reads);
    answer(g, question(g, ACCESS_PERM), ALLOW);
    ENDED(child, 0);
    child = asker(preads);
    answer(g, question(g, ACCESS_PERM), DENY);
    ENDED(child, EPERM);
    close(held_open);
    IS(mark(g, ADD, ACCESS_PERM | ONDIR, "d"), 0);
    child = asker(lists);
    answer(g, question(g, ACCESS_PERM), DENY);
    ENDED(child, EPERM);
    IS(mark(g, FLUSH, 0, "."), 0);

    // A new file is asked about too, and stays if it is refused.
    IS(mark(g, ADD, OPEN_PERM | ON_CHILD, "."), 0);
    child = asker(creates);
    answer(g, question(g, OPEN_PERM), DENY);
    ENDED(child, EPERM);
    CHECK(access("new", F_OK) == 0, "the refused new file is not there");
    unlink("new");
    IS(mark(g, FLUSH, 0, "."), 0);

    // To run a program: its own question first.
    IS(mark(g, ADD, OPEN_PERM | EXEC_PERM, "true"), 0);
    child = asker(runs);
    answer(g, question(g, EXEC_PERM), ALLOW);
    answer(g, question(g, OPEN_PERM), DENY);
    ENDED(child, EPERM);
    child = asker(runs);
    answer(g, question(g, EXEC_PERM), DENY);
    ENDED(child, EPERM);
    IS(mark(g, REMOVE, OPEN_PERM, "true"), 0);
    child = asker(runs);
    answer(g, question(g, EXEC_PERM), ALLOW);
    ENDED(child, 0);
    IS(mark(g, FLUSH, 0, "."), 0);

    // The group gone, whoever waits may go on: read, or not read.
    for (int read_first = 0; read_first < 2; read_first++) {
        IS(mark(g, ADD, OPEN_PERM, "f"), 0);
        child = asker(opens);
        p.fd = g;
        CHECK(poll(&p, 1, 5000) == 1, "no question");
        if (read_first)
            e = question(g, OPEN_PERM);
        close(g);
        if (read_first)
            close(e.fd);
        ENDED(child, 0);
        g = asked = init(NONBLOCK | class, O_RDONLY);
    }
    close(g);
    asked = -1;
}

// Who is asked first, and that a refusal is told to no one after.
static void test_order(void) {
    int late = init(NONBLOCK, 0), content = init(NONBLOCK | CLASS_CONTENT, 0), pre = init(NONBLOCK | CLASS_PRE, 0);
    IS(mark(late, ADD, OPEN, "f"), 0);
    IS(mark(content, ADD, OPEN_PERM, "f"), 0);
    IS(mark(pre, ADD, OPEN_PERM, "f"), 0);
    pid_t child = asker(opens);
    struct event e = question(pre, OPEN_PERM);
    HEARD(content, 0);
    answer(pre, e, ALLOW);
    answer(content, question(content, OPEN_PERM), DENY);
    ENDED(child, EPERM);
    HEARD(late, 0);
    close(late); close(content); close(pre);
}

static void test_overflow(void) {
    int g = init(NONBLOCK | DFIDS | NAMES, 0), more = init(NONBLOCK | DFIDS | NAMES | 0x10, 0);
    char name[32];
    // A name each, for what is like another joins it.
    IS(mkdir("many", 0755), 0);
    IS(mark(g, ADD, CREATE | ONDIR, "many"), 0);
    IS(mark(more, ADD, CREATE | ONDIR, "many"), 0);
    int n = 0;
    for (int i = 0; i < 16384 + 100; i++) {
        snprintf(name, sizeof(name), "many/%d", i);
        n += mkdir(name, 0755) < 0 ? 0 : 1;
        rmdir(name);
    }
    CHECK(n == 16484, "%d made", n);
    for (int i = 0; i < 2; i++) {
        int from = i == 0 ? g : more, count = 0, overflows = 0, joined = 0;
        static char buf[1 << 16] __attribute__((aligned(8)));
        ssize_t got;
        struct event e = {0};
        while ((got = read(from, buf, sizeof(buf))) > 0) {
            for (ssize_t at = 0; at < got; at += e.len) {
                memcpy(&e, buf + at, sizeof(e));
                count++;
                overflows += e.mask == OVERFLOWED;
                joined += e.mask != (CREATE | ONDIR) && e.mask != OVERFLOWED;
            }
        }
        if (i == 0)
            CHECK(count == 16385 && overflows == 1 && e.mask == OVERFLOWED && e.fd == -1 && e.pid == 0 && joined == 0,
                    "%d events, %d overflows, the last %#llx of %d", count, overflows, (unsigned long long) e.mask, e.pid);
        else
            CHECK(count == 16484 && overflows == 0, "%d events with no limit, %d overflows", count, overflows);
    }
    // And there is room again.
    IS(mkdir("many/x", 0755), 0);
    HEARD(g, CREATE | ONDIR);
    rmdir("many/x");
    rmdir("many");
    close(g);
    close(more);
}

// What a program without privilege may have.
static void test_unprivileged(void) {
    IS(chmod(".", 0777), 0);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        fails = 0;
        if (setresgid(1000, 1000, 1000) < 0 || setresuid(1000, 1000, 1000) < 0)
            _exit(9);
        IS(init(0, 0), -EPERM);
        IS(init(CLASS_CONTENT, 0), -EPERM);
        IS(init(FIDS | 0x10, 0), -EPERM);
        IS(init(FIDS | 0x20, 0), -EPERM);
        IS(init(FIDS | PIDFDS, 0), -EPERM);
        int g = init(FIDS | NONBLOCK, 0);
        CHECK(g >= 0, "a FID group: %s", strerror(errno));
        put("mine", "x");
        IS(mark(g, ADD, OPEN | CLOSE_WRITE, "mine"), 0);
        IS(mark(g, ADD | MOUNTS, OPEN, "."), -EPERM);
        IS(mark(g, ADD | FILESYSTEM, OPEN, "."), -EPERM);
        IS(mark(g, ADD, OPEN, "secret"), -EACCES);
        touch("mine");
        HEARD(g, OPEN);
        CHECK(last.pid == getpid(), "its own pid is %d", last.pid);
        pid_t other = fork();
        if (other == 0) {
            touch("mine");
            _exit(0);
        }
        waitpid(other, NULL, 0);
        HEARD(g, OPEN);
        CHECK(last.pid == 0, "another's pid is %d", last.pid);
        fflush(stdout);
        _exit(fails != 0);
    }
    ENDED(child, 0);
    unlink("mine");
}

static void test_sysctls(void) {
    static const struct { const char *path; int want; } files[] = {
        {"/proc/sys/fs/fanotify/max_queued_events", 16384}, {"/proc/sys/fs/fanotify/max_user_groups", 128},
        {"/proc/sys/fs/fanotify/max_user_marks", 0}};
    for (int i = 0; i < 3; i++) {
        char text[32] = "";
        int fd = open(files[i].path, O_RDONLY);
        CHECK(fd >= 0 && read(fd, text, sizeof(text) - 1) > 0, "%s: %s", files[i].path, strerror(errno));
        CHECK(files[i].want == 0 ? atoi(text) >= 8192 : atoi(text) == files[i].want, "%s: %s", files[i].path, text);
        close(fd);
    }
}

// The root has no name, and an anonymous file no path. Asked after the first
// AOK once died of the second, while anybody at all listened.
static void test_nameless(void) {
    int by_ino = init(NONBLOCK | FIDS, O_RDONLY), watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    struct stat root;
    struct inotify_event told = {0};
    IS(stat("/", &root), 0);
    IS(mark(by_ino, ADD, ATTRIB | ONDIR, "/"), 0);
    CHECK(inotify_add_watch(watch, "/", IN_ATTRIB) > 0, "inotify of /: %s", strerror(errno));
    IS(chmod("/", root.st_mode & 07777), 0);
    HEARD(by_ino, ATTRIB | ONDIR);
    IS(read(watch, &told, sizeof(told)), sizeof(told));
    CHECK(told.mask == (IN_ATTRIB | IN_ISDIR), "inotify heard %#x", told.mask);

    int fds[8], p[2], n = 0;
    CHECK(pipe(p) == 0, "pipe");
    fds[n++] = p[0];
    fds[n++] = p[1];
    fds[n++] = socket(AF_UNIX, SOCK_STREAM, 0);
    fds[n++] = eventfd(0, 0);
    fds[n++] = epoll_create1(0);
    fds[n++] = watch;
    fds[n++] = (int) syscall(SYS_memfd_create, "aok", 0);
    struct timespec now[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
    for (int i = 0; i < n; i++) {
        // What they answer is for others to say (utimens): here, that they do.
        (void) !futimens(fds[i], now);
        (void) !fchmod(fds[i], 0600);
        (void) !fchown(fds[i], 0, 0);
        (void) !ftruncate(fds[i], 0);
        (void) !fsetxattr(fds[i], "user.aok", "x", 1, 0);
        (void) !fremovexattr(fds[i], "user.aok");
        close(fds[i]);
    }
    close(by_ino);
}

int main(int argc, char **argv) {
    if (argc > 0 && strcmp(argv[0], "true") == 0)
        return 0;
    alarm(100);
    char scratch[] = "/tmp/fanc.XXXXXX", self[PATH_MAX] = "";
    // On a tmpfs of its own, where nothing else is done.
    if (readlink("/proc/self/exe", self, sizeof(self) - 1) < 0 || mkdtemp(scratch) == NULL ||
            mount("fan", scratch, "tmpfs", 0, NULL) < 0 || chdir(scratch) < 0) {
        printf("FAIL a place in /tmp: %s\n", strerror(errno));
        return 1;
    }
    int from = open(self, O_RDONLY), to = open("true", O_CREAT | O_WRONLY, 0755);
    static char block[1 << 16];
    for (ssize_t n; (n = read(from, block, sizeof(block))) > 0;)
        CHECK(write(to, block, (size_t) n) == n, "copying the program: %s", strerror(errno));
    close(from);
    close(to);
    put("f", "0123456789");
    put("g", "0123456789");
    mkdir("d", 0755);
    put("d/x", "0123456789");
    put("secret", "x");
    chmod("secret", 0600);

    test_init();
    test_mark_errors();
    test_marks();
    test_ignored();
    test_mounts();
    test_descriptor();
    test_who();
    test_thread();
    test_questions(CLASS_CONTENT);
    test_questions(CLASS_PRE);
    test_order();
    test_overflow();
    test_unprivileged();
    test_sysctls();
    test_nameless();

    CHECK(chdir("/") == 0 && umount(scratch) == 0 && rmdir(scratch) == 0, "cleaning up: %s", strerror(errno));
    printf("fanotify_calls: %s\n", fails == 0 ? "PASS" : "FAIL");
    return fails != 0;
}
