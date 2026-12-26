// What a FUSE daemon is offered and told, and what it may leave out or say
// unasked: FUSE_DONT_MASK, the umask, reads and writes larger than one request,
// a FLUSH it does not have, and notices about what the kernel caches.
//
// AOK offered a daemon no features at all. fuse-overlayfs asks for
// FUSE_DONT_MASK whatever it is offered, and libfuse ends the session of a
// daemon that asks for what it was not: it died as it started. The umask was
// sent as 0, and a write or read past 128 KiB came back short. close() failed with
// ENOSYS where the daemon had no FLUSH, and a notice was refused with EINVAL,
// which fuse-overlayfs (one after each unlink) did not survive. Nor did it
// survive losing a name of a file the kernel had already forgotten. Reading
// /proc/self/mountinfo, which umount does, stopped both for good.
//
// Speaks the raw protocol, so it needs no packages. Passes on Linux 6.12.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include "test_common.h"

enum { LOOKUP = 1, FORGET = 2, GETATTR = 3, SETATTR = 4, MKNOD = 8, MKDIR = 9, UNLINK = 10, RMDIR = 11, RENAME = 12, OPEN = 14, READ = 15,
    WRITE = 16, RELEASE = 18, FLUSH = 25, INIT = 26, CREATE = 35, INTERRUPT = 36, DESTROY = 38, RENAME2 = 45, BATCH_FORGET = 42 };
#define DONT_MASK (1u << 6)
#define MAX_WRITE (64 * 1024)
#define BIG 300000

struct in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid, padding; };
struct out_header { uint32_t len; int32_t error; uint64_t unique; };
struct attr { uint64_t ino, size, blocks, atime, mtime, ctime; uint32_t atimensec, mtimensec, ctimensec,
    mode, nlink, uid, gid, rdev, blksize, flags; };
struct entry { uint64_t nodeid, generation, entry_valid, attr_valid; uint32_t entry_nsec, attr_nsec; struct attr attr; };

// What the daemon was told, for the test to look at.
static struct seen {
    volatile uint32_t offered, umask, mode, flushes;
    volatile uint32_t largest_write;
    volatile uint32_t rename_flags;
    volatile int names_lost, unheld; // UNLINK, RMDIR, RENAME; of a file not looked up
    volatile int spliced;
    volatile int notices, refused, bad; // errno of the last refused, and of a malformed one
} *seen;
static uint32_t modes[8];
static char names[8][16];
static int64_t lookups[8];
static int nnodes;
static char data[BIG];
static size_t size;

static struct attr attr_of(uint64_t node) {
    struct attr a = {.ino = node, .nlink = 1, .blksize = 4096, .uid = getuid(), .gid = getgid()};
    a.mode = node == 1 ? S_IFDIR | 0755 : modes[node - 2];
    if (S_ISREG(a.mode))
        a.size = size;
    return a;
}

static void answer(int dev, uint64_t unique, int error, const void *body, size_t len) {
    static char out[sizeof(struct out_header) + 256 * 1024];
    struct out_header h = {(uint32_t) (sizeof(h) + len), error, unique};
    memcpy(out, &h, sizeof(h));
    if (len > 0)
        memcpy(out + sizeof(h), body, len);
    if (write(dev, out, h.len) < 0 && errno != ENOENT)
        _exit(3);
}

// A short answer the way libfuse sends one: the header goes into a pipe saying
// more than there turns out to be, and is corrected where it was.
static void answer_spliced(int dev, uint64_t unique, const void *body, size_t len) {
    static struct out_header h;
    int p[2];
    h = (struct out_header) {(uint32_t) (sizeof(h) + len + 4096), 0, unique};
    struct iovec iov = {&h, sizeof(h)};
    if (pipe(p) < 0 || vmsplice(p[1], &iov, 1, 0) != sizeof(h) || write(p[1], body, len) != (ssize_t) len)
        _exit(4);
    h.len = (uint32_t) (sizeof(h) + len);
    // Counted first: whoever asked goes on before splice returns.
    seen->spliced++;
    if (splice(p[0], NULL, dev, NULL, h.len, 0) != (ssize_t) h.len) {
        seen->spliced--;
        answer(dev, unique, -EIO, NULL, 0);
    }
    close(p[0]);
    close(p[1]);
}

// A name is about to go: does the kernel still hold the file?
static int losing(const char *name) {
    for (int i = 0; i < nnodes; i++)
        if (strcmp(names[i], name) == 0) {
            seen->names_lost++;
            seen->unheld += lookups[i] <= 0;
            return i;
        }
    return -1;
}

static void forget(uint64_t node, uint64_t count) {
    if (node >= 2 && node < 2 + 8)
        lookups[node - 2] -= (int64_t) count;
}

// A notice has no request it answers: unique is 0 and the error is its code.
static int notice(int dev, int code, const void *body, size_t len) {
    char out[128];
    struct out_header h = {(uint32_t) (sizeof(h) + len), code, 0};
    memcpy(out, &h, sizeof(h));
    memcpy(out + sizeof(h), body, len);
    return write(dev, out, h.len) < 0 ? errno : 0;
}

static void send_notices(int dev) {
    // ENOENT says the kernel has nothing cached to drop.
    struct { uint64_t node; int64_t off, len; } inode = {1, 0, 0};
    struct { uint64_t parent; uint32_t namelen, flags; char name[8]; } entry = {1, 1, 0, "d"};
    struct { uint64_t parent, child; uint32_t namelen, padding; char name[8]; } gone = {1, 99, 4, 0, "none"};
    int err[3] = {notice(dev, 2, &inode, sizeof(inode)), notice(dev, 3, &entry, 16 + 2), notice(dev, 6, &gone, 24 + 5)};
    for (int i = 0; i < 3; i++) {
        if (err[i] == 0 || err[i] == ENOENT)
            seen->notices++;
        else
            seen->refused = err[i];
    }
    seen->bad = notice(dev, 2, &inode, 8);
}

static void serve(int dev, uint32_t want) {
    static char buf[MAX_WRITE + 8192];
    for (;;) {
        ssize_t n = read(dev, buf, sizeof(buf));
        if (n < 0 && (errno == EINTR || errno == ENOENT))
            continue;
        if (n < 0)
            _exit(0);
        struct in_header *in = (struct in_header *) buf;
        char *arg = buf + sizeof(*in);
        uint32_t *u = (uint32_t *) arg;
        struct entry e = {0};
        const char *name = NULL;
        switch (in->opcode) {
            case INIT: {
                uint32_t out[16] = {7, 31, u[2], want};
                seen->offered = u[3];
                out[5] = MAX_WRITE;
                answer(dev, in->unique, 0, out, sizeof(out));
                break;
            }
            case LOOKUP:
                for (int i = 0; i < nnodes; i++)
                    if (strcmp(names[i], arg) == 0)
                        e.nodeid = (uint64_t) i + 2;
                if (e.nodeid != 0) {
                    e.attr = attr_of(e.nodeid);
                    lookups[e.nodeid - 2]++;
                }
                answer(dev, in->unique, e.nodeid != 0 ? 0 : -ENOENT, &e, e.nodeid != 0 ? sizeof(e) : 0);
                break;
            case SETATTR: case GETATTR: {
                // As fuse-overlayfs does for everything: look at another file.
                struct stat other;
                stat("/tmp", &other);
                struct { uint64_t valid; uint32_t nsec, dummy; struct attr attr; } out = {0, 0, 0, attr_of(in->nodeid)};
                answer(dev, in->unique, 0, &out, sizeof(out));
                break;
            }
            case CREATE: // flags, mode, umask, padding
                seen->mode = u[1]; seen->umask = u[2]; name = arg + 16;
                break;
            case MKNOD: // mode, rdev, umask, padding
                seen->mode = u[0]; seen->umask = u[2]; name = arg + 16;
                break;
            case MKDIR: // mode, umask
                seen->mode = u[0] | S_IFDIR; seen->umask = u[1]; name = arg + 8;
                break;
            case OPEN: {
                uint64_t out[2] = {0, 0};
                answer(dev, in->unique, 0, out, sizeof(out));
                break;
            }
            case READ: case WRITE: {
                uint64_t at = ((uint64_t *) arg)[1];
                uint32_t len = u[4], out[2] = {len, 0};
                if (at > BIG || len > BIG - at)
                    len = at > BIG ? 0 : (uint32_t) (BIG - at);
                if (in->opcode == WRITE) {
                    if (out[0] > seen->largest_write)
                        seen->largest_write = out[0];
                    memcpy(data + at, arg + 40, len);
                    if (at + len > size)
                        size = at + len;
                    out[0] = len;
                    answer(dev, in->unique, 0, out, sizeof(out));
                } else {
                    if (at + len > size)
                        len = at > size ? 0 : (uint32_t) (size - at);
                    if (len > 0 && len < u[4] && len <= 32768)
                        answer_spliced(dev, in->unique, data + at, len);
                    else
                        answer(dev, in->unique, 0, data + at, len);
                }
                break;
            }
            case FLUSH:
                // The program is in close() and holds no directory's lock, which
                // Linux takes for a notice about a name.
                if (seen->flushes++ == 0)
                    send_notices(dev);
                answer(dev, in->unique, -ENOSYS, NULL, 0);
                break;
            case RENAME2: // newdir (64 bits), flags
                seen->rename_flags = u[2];
                // fallthrough
            case RENAME: { // newdir
                const char *from = arg + (in->opcode == RENAME ? 8 : 16), *to = from + strlen(from) + 1;
                int a = losing(from), b = losing(to);
                if (b >= 0)
                    snprintf(names[b], sizeof(names[b]), "%s", in->opcode == RENAME ? "" : from);
                if (a >= 0)
                    snprintf(names[a], sizeof(names[a]), "%s", to);
                answer(dev, in->unique, 0, NULL, 0);
                break;
            }
            case UNLINK: case RMDIR: {
                int i = losing(arg);
                if (i >= 0)
                    names[i][0] = '\0';
                answer(dev, in->unique, 0, NULL, 0);
                break;
            }
            case RELEASE:
                answer(dev, in->unique, 0, NULL, 0);
                break;
            case FORGET:
                forget(in->nodeid, *(uint64_t *) arg);
                break;
            case BATCH_FORGET: // count, padding, then node and count of each
                for (uint32_t i = 0; i < u[0]; i++)
                    forget(((uint64_t *) arg)[1 + 2 * i], ((uint64_t *) arg)[2 + 2 * i]);
                break;
            case INTERRUPT: case DESTROY:
                break;
            default:
                answer(dev, in->unique, -ENOSYS, NULL, 0);
        }
        if (name != NULL) {
            snprintf(names[nnodes], sizeof(names[0]), "%s", name);
            lookups[nnodes] = 1;
            modes[nnodes++] = seen->mode;
            struct { struct entry e; uint64_t fh, flags; } out = {.e = {.nodeid = (uint64_t) nnodes + 1}};
            out.e.attr = attr_of(out.e.nodeid);
            answer(dev, in->unique, 0, &out, in->opcode == CREATE ? sizeof(out) : sizeof(out.e));
        }
    }
}

static void check_told(const char *what, uint32_t mode) {
    test_check(seen->umask == 027 && seen->mode == mode, "%s: told mode %o umask %o, want %o and 27",
            what, seen->mode, seen->umask, mode);
}

static int session(const char *dir, uint32_t want) {
    int dev = open("/dev/fuse", O_RDWR);
    char options[128];
    snprintf(options, sizeof(options), "fd=%d,rootmode=40000,user_id=%d,group_id=%d", dev, (int) getuid(), (int) getgid());
    if (dev < 0 || mount("fuse_init_flags", dir, "fuse", 0, options) < 0) {
        printf("fuse_init_flags: SKIP (no FUSE mount: %s)\n", strerror(errno));
        return -1;
    }
    memset(seen, 0, sizeof(*seen));
    pid_t pid = fork();
    if (pid == 0)
        serve(dev, want);
    close(dev);
    // With the mask left to it the daemon is given what the program asked for.
    uint32_t off = want & DONT_MASK ? 0 : 027;
    char path[128];
    umask(027);
    snprintf(path, sizeof(path), "%s/d", dir);
    test_check_eq("mkdir", mkdir(path, 0777), 0);
    check_told("mkdir", S_IFDIR | (0777 & ~off));
    test_check(seen->offered & DONT_MASK, "FUSE_DONT_MASK is offered: %#x", seen->offered);
    snprintf(path, sizeof(path), "%s/p", dir);
    test_check_eq("mkfifo", mkfifo(path, 0666), 0);
    check_told("mkfifo", S_IFIFO | (0666 & ~off));
    snprintf(path, sizeof(path), "%s/f", dir);
    int fd = open(path, O_RDWR | O_CREAT, 0666);
    test_check(fd >= 0, "open: %s", strerror(errno));
    check_told("open", S_IFREG | (0666 & ~off));

    static char out[BIG], back[BIG];
    for (int i = 0; i < BIG; i++)
        out[i] = (char) (i * 31 + i / 251);
    memset(back, 0, sizeof(back));
    test_check_eq("a write of several requests", write(fd, out, BIG), BIG);
    test_check(seen->largest_write <= MAX_WRITE, "none over max_write, %u", seen->largest_write);
    test_check_eq("read back", pread(fd, back, BIG, 0), BIG);
    test_check(memcmp(out, back, BIG) == 0, "is what was written");
    test_check_eq("a read that meets the end", pread(fd, back, BIG, 100000), BIG - 100000);
    test_check(memcmp(out + 100000, back, BIG - 100000) == 0, "has the rest");
    test_check_eq("close, where there is no FLUSH", close(fd), 0);
    fd = open(path, O_RDONLY);
    memset(back, 0, 8192);
    test_check_eq("a short read, spliced", pread(fd, back, 8192, BIG - 1000), 1000);
    test_check(memcmp(out + BIG - 1000, back, 1000) == 0, "has what is there");
    test_check(seen->spliced > 0, "the daemon spliced it");
    test_check_eq("and again", close(fd), 0);
    test_check_eq("which is asked for once", seen->flushes, 1);
    test_check(seen->notices == 3, "%d of 3 notices taken, errno %d", seen->notices, seen->refused);
    test_check_eq("a malformed one is EINVAL", seen->bad, EINVAL);
    char other[128];
    snprintf(other, sizeof(other), "%s/p", dir);
    test_check_eq("RENAME_EXCHANGE", syscall(SYS_renameat2, AT_FDCWD, path, AT_FDCWD, other, 2), 0);
    test_check_eq("is asked of the daemon", seen->rename_flags, 2);
    test_check_eq("a rename over a file", rename(path, other), 0);
    test_check_eq("unlink", unlink(other), 0);
    snprintf(other, sizeof(other), "%s/d", dir);
    test_check_eq("rmdir", rmdir(other), 0);
    test_check(seen->names_lost == 6 && seen->unheld == 0,
            "of 6 names taken away, %d seen and %d of files already forgotten", seen->names_lost, seen->unheld);
    // Who shows the mounts must not wait for the daemon with them locked.
    char line[1024];
    int found = 0;
    FILE *mounts = fopen("/proc/self/mountinfo", "r");
    while (mounts != NULL && fgets(line, sizeof(line), mounts) != NULL)
        if (strstr(line, dir) != NULL) {
            struct stat s;
            unsigned major_no = 0, minor_no = 0;
            found = sscanf(line, "%*d %*d %u:%u", &major_no, &minor_no) == 2 && stat(dir, &s) == 0 &&
                    major(s.st_dev) == major_no && minor(s.st_dev) == minor_no;
        }
    if (mounts != NULL)
        fclose(mounts);
    test_check(found, "/proc/self/mountinfo has the mount, with the device stat gives");
    test_check_eq("umount", umount(dir), 0);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    seen = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char dir[] = "/tmp/fuseflags.XXXXXX";
    if (seen == MAP_FAILED || mkdtemp(dir) == NULL)
        return 2;
    int res = session(dir, DONT_MASK);
    if (res == 0)
        session(dir, 0);
    rmdir(dir);
    return res < 0 && failures_total == 0 ? 0 : finish_suite("fuse_init_flags");
}
