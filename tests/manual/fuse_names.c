// What the kernel remembers of a FUSE mount's files between calls: that it holds
// on to what it has looked up, believes a name and its attributes for as long as
// the daemon said, notices its own changes and the daemon's, and gives every
// reference back exactly once.
//
// AOK looked every name up again for every call and sent FORGET at once. A
// daemon may do that much work again each time, and fuse-overlayfs did: it read
// a whole directory for each name in it. It also lost files it had been told to
// forget, so that rm -rf of a directory copied and then moved left some behind.
//
// Speaks the raw protocol, so it needs no packages. Passes on Linux 6.12.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "test_common.h"

enum { LOOKUP = 1, FORGET = 2, GETATTR = 3, SETATTR = 4, MKNOD = 8, MKDIR = 9, UNLINK = 10, RMDIR = 11, RENAME = 12, LINK = 13,
    OPEN = 14, READ = 15, WRITE = 16, RELEASE = 18, FLUSH = 25, INIT = 26, CREATE = 35, INTERRUPT = 36, DESTROY = 38, RENAME2 = 45,
    BATCH_FORGET = 42 };
#define FOREVER 1000000000ull
#define NODES 64
#define CROWD 20000   // more names than AOK remembers
#define CROWD_NODE 1000

struct in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid, padding; };
struct out_header { uint32_t len; int32_t error; uint64_t unique; };
struct attr { uint64_t ino, size, blocks, atime, mtime, ctime; uint32_t atimensec, mtimensec, ctimensec,
    mode, nlink, uid, gid, rdev, blksize, flags; };
struct entry { uint64_t nodeid, generation, entry_valid, attr_valid; uint32_t entry_nsec, attr_nsec; struct attr attr; };

// The daemon's files, which the test also looks at and changes behind the
// kernel's back. Only one side runs at a time.
static struct tree {
    struct { uint32_t mode, nlink; uint64_t size; volatile int64_t lookups; int stale; } node[NODES];
    struct { uint64_t parent, node; char name[32]; } name[NODES];
    uint64_t next;
    uint64_t valid;
    uint32_t valid_nsec;
    char watch[32];
    volatile int looked, asked;   // LOOKUPs of `watch`, and GETATTRs of anything
    volatile int unheld, over;    // requests about, and FORGETs of, what was not handed out
    volatile int64_t crowd;
    volatile int slow;            // a slow request has arrived
} *t;

static char root[] = "/tmp/fusenames.XXXXXX";
static int dev;

static int find(uint64_t parent, const char *name) {
    for (int i = 0; i < NODES; i++)
        if (t->name[i].node != 0 && t->name[i].parent == parent && strcmp(t->name[i].name, name) == 0)
            return i;
    return -1;
}

static void put_name(uint64_t parent, const char *name, uint64_t node) {
    int i = 0;
    while (t->name[i].node != 0)
        i++;
    t->name[i].parent = parent;
    snprintf(t->name[i].name, sizeof(t->name[i].name), "%s", name);
    t->name[i].node = node;
}

static uint64_t make(uint64_t parent, const char *name, uint32_t mode) {
    uint64_t n = t->next++;
    t->node[n].mode = mode;
    t->node[n].nlink = 1;
    put_name(parent, name, n);
    return n;
}

static struct attr attr_of(uint64_t n) {
    struct attr a = {.ino = n, .nlink = 1, .blksize = 4096, .uid = getuid(), .gid = getgid(), .mode = S_IFREG | 0644};
    if (n < NODES) {
        a.mode = t->node[n].mode;
        a.nlink = t->node[n].nlink;
        a.size = t->node[n].size;
    }
    return a;
}

static void answer(uint64_t unique, int error, const void *body, size_t len) {
    char out[4096 + 64];
    struct out_header h = {(uint32_t) (sizeof(h) + len), error, unique};
    memcpy(out, &h, sizeof(h));
    if (len > 0)
        memcpy(out + sizeof(h), body, len);
    if (write(dev, out, h.len) < 0 && errno != ENOENT)
        _exit(3);
}

static void hand_out(uint64_t unique, uint64_t n, int open) {
    struct { struct entry e; uint64_t fh, flags; } out = {.e = {.nodeid = n, .entry_valid = t->valid, .attr_valid = t->valid,
        .entry_nsec = t->valid_nsec, .attr_nsec = t->valid_nsec, .attr = attr_of(n)}};
    if (n >= CROWD_NODE)
        t->crowd++;
    else
        t->node[n].lookups++;
    answer(unique, 0, &out, open ? sizeof(out) : sizeof(out.e));
}

static void forget(uint64_t n, uint64_t count) {
    volatile int64_t *held = n >= CROWD_NODE ? &t->crowd : &t->node[n].lookups;
    *held -= (int64_t) count;
    if (*held < 0)
        t->over++;
}

static void drop_name(int i) {
    t->node[t->name[i].node].nlink--;
    t->name[i].node = 0;
}

static void serve(void) {
    static char buf[128 * 1024 + 8192];
    for (;;) {
        ssize_t len = read(dev, buf, sizeof(buf));
        if (len < 0 && (errno == EINTR || errno == ENOENT))
            continue;
        if (len < 0)
            _exit(0);
        struct in_header *in = (struct in_header *) buf;
        char *arg = buf + sizeof(*in);
        uint32_t *u = (uint32_t *) arg;
        uint64_t *q = (uint64_t *) arg;
        uint64_t n = in->nodeid;
        if (n > 1 && n < NODES && in->opcode != FORGET) {
            if (t->node[n].lookups <= 0)
                t->unheld++;
            if (t->node[n].stale && in->opcode != RELEASE) {
                answer(in->unique, -ESTALE, NULL, 0);
                continue;
            }
        }
        switch (in->opcode) {
            case INIT: {
                uint32_t out[16] = {7, 31, u[2], 0, 0, 65536};
                answer(in->unique, 0, out, sizeof(out));
                break;
            }
            case LOOKUP: {
                int i = find(n, arg), v;
                t->looked += strcmp(arg, t->watch) == 0;
                if (strncmp(arg, "slow", 4) == 0) {
                    t->slow = 1;
                    usleep(300000);
                }
                if (i >= 0) {
                    hand_out(in->unique, t->name[i].node, 0);
                } else if (sscanf(arg, "crowd%d", &v) == 1) {
                    hand_out(in->unique, (uint64_t) (CROWD_NODE + v), 0);
                } else if (strncmp(arg, "never", 5) == 0) {
                    struct entry none = {.entry_valid = t->valid, .entry_nsec = t->valid_nsec};
                    answer(in->unique, 0, &none, sizeof(none));
                } else {
                    answer(in->unique, -ENOENT, NULL, 0);
                }
                break;
            }
            case SETATTR: // valid, padding, fh, size, ...; mode is the 17th word
                if (u[0] & 1)
                    t->node[n].mode = (t->node[n].mode & S_IFMT) | (u[17] & 07777);
                if (u[0] & 8)
                    t->node[n].size = q[2];
                // fallthrough
            case GETATTR: {
                struct { uint64_t valid; uint32_t nsec, dummy; struct attr attr; } out = {t->valid, t->valid_nsec, 0, attr_of(n)};
                t->asked += in->opcode == GETATTR;
                answer(in->unique, 0, &out, sizeof(out));
                break;
            }
            case CREATE:
                hand_out(in->unique, make(n, arg + 16, S_IFREG | (u[1] & 07777)), 1);
                break;
            case MKNOD:
                hand_out(in->unique, make(n, arg + 16, u[0]), 0);
                break;
            case MKDIR:
                hand_out(in->unique, make(n, arg + 8, S_IFDIR | (u[0] & 07777)), 0);
                break;
            case LINK:
                put_name(n, arg + 8, q[0]);
                t->node[q[0]].nlink++;
                hand_out(in->unique, q[0], 0);
                break;
            case RENAME: case RENAME2: {
                const char *from = arg + (in->opcode == RENAME ? 8 : 16), *to = from + strlen(from) + 1;
                int a = find(n, from), b = find(q[0], to);
                if (in->opcode == RENAME2 && a >= 0 && b >= 0) {
                    uint64_t was = t->name[a].node;
                    t->name[a].node = t->name[b].node;
                    t->name[b].node = was;
                } else if (a >= 0) {
                    if (b >= 0)
                        drop_name(b);
                    t->name[a].parent = q[0];
                    snprintf(t->name[a].name, sizeof(t->name[a].name), "%s", to);
                }
                answer(in->unique, a >= 0 ? 0 : -ENOENT, NULL, 0);
                break;
            }
            case UNLINK: case RMDIR: {
                int i = find(n, arg);
                if (strncmp(arg, "slow", 4) == 0) {
                    t->slow = 1;
                    usleep(300000);
                }
                if (i >= 0)
                    drop_name(i);
                answer(in->unique, i >= 0 ? 0 : -ENOENT, NULL, 0);
                break;
            }
            case OPEN: {
                uint64_t out[2] = {0, 0};
                answer(in->unique, 0, out, sizeof(out));
                break;
            }
            case WRITE: {
                uint32_t out[2] = {u[4], 0};
                if (q[1] + u[4] > t->node[n].size)
                    t->node[n].size = q[1] + u[4];
                answer(in->unique, 0, out, sizeof(out));
                break;
            }
            case READ: case RELEASE: case FLUSH:
                answer(in->unique, 0, NULL, 0);
                break;
            case FORGET:
                forget(n, q[0]);
                break;
            case BATCH_FORGET:
                for (uint32_t i = 0; i < u[0]; i++)
                    forget(q[1 + 2 * i], q[2 + 2 * i]);
                break;
            case INTERRUPT: case DESTROY:
                break;
            default:
                answer(in->unique, -ENOSYS, NULL, 0);
        }
    }
}

static const char *at(const char *name) {
    static char path[4][128];
    static int i;
    i = (i + 1) % 4;
    snprintf(path[i], sizeof(path[i]), "%s/%s", root, name);
    return path[i];
}

static struct stat st;
static int look(const char *name) {
    return stat(at(name), &st) < 0 ? errno : 0;
}

static void watch(const char *name) {
    snprintf(t->watch, sizeof(t->watch), "%s", name);
    t->looked = t->asked = 0;
}

static int notice(int code, const void *body, size_t len) {
    char out[128];
    struct out_header h = {(uint32_t) (sizeof(h) + len), code, 0};
    memcpy(out, &h, sizeof(h));
    memcpy(out + sizeof(h), body, len);
    return write(dev, out, h.len) < 0 ? errno : 0;
}

static int inval_inode(uint64_t n) {
    struct { uint64_t node; int64_t off, len; } body = {n, -1, 0};
    return notice(2, &body, sizeof(body));
}

static int inval_entry(uint64_t parent, const char *name) {
    struct { uint64_t parent; uint32_t len, flags; char name[32]; } body = {parent, (uint32_t) strlen(name), 0, ""};
    strcpy(body.name, name);
    return notice(3, &body, 16 + body.len + 1);
}

static int deleted(uint64_t parent, uint64_t child, const char *name) {
    struct { uint64_t parent, child; uint32_t len, padding; char name[32]; } body = {parent, child, (uint32_t) strlen(name), 0, ""};
    strcpy(body.name, name);
    return notice(6, &body, 24 + body.len + 1);
}

// FORGET has no answer, so nothing says when it has been read.
static int64_t left(uint64_t n) {
    for (int i = 0; i < 200 && t->node[n].lookups != 0; i++)
        usleep(10000);
    return t->node[n].lookups;
}

static pid_t start(uint64_t valid, uint32_t nsec) {
    char options[128];
    dev = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    snprintf(options, sizeof(options), "fd=%d,rootmode=40000,user_id=%d,group_id=%d", dev, (int) getuid(), (int) getgid());
    if (dev < 0 || mount("fuse_names", root, "fuse", 0, options) < 0)
        return -1;
    memset(t, 0, sizeof(*t));
    t->valid = valid;
    t->valid_nsec = nsec;
    t->next = 2;
    t->node[1].mode = S_IFDIR | 0755;
    t->node[1].nlink = 2;
    pid_t pid = fork();
    if (pid == 0)
        serve();
    return pid;
}

static void stop(pid_t pid) {
    test_check_eq("no request about a file that was not held", t->unheld, 0);
    test_check_eq("no FORGET of more than was handed out", t->over, 0);
    test_check_eq("umount", umount(root), 0);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    close(dev);
}

// Runs one call in a child that is killed while the daemon is working on it.
static void killed_in(const char *name, int unlinks) {
    t->slow = 0;
    pid_t pid = fork();
    if (pid == 0) {
        if (unlinks)
            unlink(at(name));
        else
            look(name);
        _exit(0);
    }
    for (int i = 0; i < 500 && !t->slow; i++)
        usleep(10000);
    test_check(t->slow, "the daemon is at it");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    usleep(500000);
}

static void believed(void) {
    uint64_t d = make(1, "d", S_IFDIR | 0755), e = make(d, "e", S_IFDIR | 0755), f = make(e, "f", S_IFREG | 0644);
    watch("f");
    for (int i = 0; i < 3; i++)
        test_check_eq("stat d/e/f", look("d/e/f"), 0);
    test_check_eq("which is looked up once", t->looked, 1);
    test_check(t->node[d].lookups > 0 && t->node[e].lookups > 0 && t->node[f].lookups > 0, "and held with what it is in");
    t->asked = 0;
    look("d/e/f");
    test_check_eq("and its attributes are believed", t->asked, 0);

    // Our own changes.
    int fd = open(at("d/e/f"), O_WRONLY);
    test_check_eq("write", write(fd, "hello", 5), 5);
    test_check(look("d/e/f") == 0 && st.st_size == 5, "a write shows, size %ld", (long) st.st_size);
    test_check(fstat(fd, &st) == 0 && st.st_size == 5, "in fstat too");
    test_check_eq("ftruncate", ftruncate(fd, 2), 0);
    test_check(look("d/e/f") == 0 && st.st_size == 2, "a truncation shows, size %ld", (long) st.st_size);
    close(fd);
    test_check_eq("chmod", chmod(at("d/e/f"), 0600), 0);
    t->asked = 0;
    test_check(look("d/e/f") == 0 && (st.st_mode & 07777) == 0600, "a chmod shows, %o", st.st_mode);
    test_check_eq("from its own answer", t->asked, 0);
    watch("new");
    fd = open(at("new"), O_CREAT | O_EXCL | O_WRONLY, 0644);
    test_check(fd >= 0, "create: %s", strerror(errno));
    close(fd);
    int before = t->looked;
    test_check_eq("what was made is there", look("new"), 0);
    test_check_eq("without asking again", t->looked, before);

    // Two names of one file.
    test_check_eq("link", link(at("new"), at("d/other")), 0);
    test_check_eq("chmod by one name", chmod(at("d/other"), 0640), 0);
    test_check(look("new") == 0 && (st.st_mode & 07777) == 0640 && st.st_nlink == 2,
            "shows by the other: %o, %d links", st.st_mode, (int) st.st_nlink);
    test_check_eq("unlink one", unlink(at("d/other")), 0);
    test_check(look("new") == 0 && st.st_nlink == 1, "and it has %d link", (int) st.st_nlink);
    test_check_eq("the other name is gone", look("d/other"), ENOENT);

    // A directory takes what is known of it along.
    watch("f");
    test_check_eq("rename a directory", rename(at("d"), at("n")), 0);
    test_check_eq("its old name is gone", look("d/e/f"), ENOENT);
    test_check_eq("its files are there", look("n/e/f"), 0);
    test_check(st.st_ino == f && t->looked == 0, "the same, not looked up again: %d", t->looked);
    test_check_eq("RENAME_EXCHANGE", syscall(SYS_renameat2, AT_FDCWD, at("n/e"), AT_FDCWD, at("new"), 2), 0);
    test_check(look("new/f") == 0 && st.st_ino == f && look("n/e") == 0 && S_ISREG(st.st_mode), "swaps them");
    uint64_t over = st.st_ino;
    test_check_eq("rename over a file", rename(at("new/f"), at("n/e")), 0);
    test_check(look("n/e") == 0 && st.st_ino == f && look("new/f") == ENOENT, "replaces it");
    test_check_eq("which is let go", left(over), 0);

    // What is deleted is let go, with what it was in.
    test_check_eq("unlink", unlink(at("n/e")), 0);
    test_check_eq("rmdir", rmdir(at("new")), 0);
    test_check_eq("rmdir", rmdir(at("n")), 0);
    test_check(left(f) == 0 && left(e) == 0 && left(d) == 0, "what was deleted is let go: %d %d %d",
            (int) t->node[f].lookups, (int) t->node[e].lookups, (int) t->node[d].lookups);

    // What is not there.
    watch("missing");
    test_check_eq("no such file", look("missing"), ENOENT);
    int once = t->looked;
    make(1, "missing", S_IFREG | 0644);
    test_check(look("missing") == 0 && t->looked > once, "ENOENT is not remembered");
    watch("never");
    test_check_eq("no such file, for how long", look("never"), ENOENT);
    test_check_eq("no such file, for how long", look("never"), ENOENT);
    test_check_eq("is remembered", t->looked, 1);
    test_check_eq("until it is made", mkdir(at("never"), 0755), 0);
    test_check_eq("by us", look("never"), 0);
}

static void told(void) {
    uint64_t d = make(1, "dir", S_IFDIR | 0755), a = make(d, "a", S_IFREG | 0644), b = make(d, "b", S_IFREG | 0644);
    test_check(look("dir/a") == 0 && look("dir/b") == 0, "two files");
    t->node[a].size = 77;
    test_check(look("dir/a") == 0 && st.st_size == 0, "a change behind the kernel's back does not show, size %ld", (long) st.st_size);
    test_check_eq("INVAL_INODE", inval_inode(a), 0);
    test_check(look("dir/a") == 0 && st.st_size == 77, "until it is told, size %ld", (long) st.st_size);
    drop_name(find(d, "a"));
    test_check_eq("nor does a name going", look("dir/a"), 0);
    test_check_eq("INVAL_ENTRY", inval_entry(d, "a"), 0);
    test_check_eq("until it is told", look("dir/a"), ENOENT);
    test_check_eq("and the file is let go", left(a), 0);
    test_check_eq("DELETE of another file by that name", deleted(d, a, "b"), ENOENT);
    test_check_eq("does nothing", look("dir/b"), 0);
    drop_name(find(d, "b"));
    test_check_eq("DELETE", deleted(d, b, "b"), 0);
    test_check_eq("of the right one does", look("dir/b"), ENOENT);
    test_check_eq("a name the kernel does not have", inval_entry(d, "zz"), ENOENT);
    test_check_eq("in a directory it does not have", inval_entry(55, "zz"), ENOENT);
    test_check_eq("a file it does not have", inval_inode(55), ENOENT);

    // A file that went and came back as another, which the daemon can only say
    // when it is asked about the first.
    uint64_t s = make(d, "s", S_IFREG | 0644);
    test_check(look("dir/s") == 0 && st.st_ino == s, "a file");
    t->node[s].stale = 1;
    t->name[find(d, "s")].node = 0;
    uint64_t s2 = make(d, "s", S_IFREG | 0600);
    int fd = open(at("dir/s"), O_RDONLY);
    test_check(fd >= 0, "ESTALE has the name looked up again: %s", strerror(errno));
    test_check(fstat(fd, &st) == 0 && st.st_ino == s2, "and gives the file there now, %d", (int) st.st_ino);
    close(fd);
    test_check_eq("the old one is let go", left(s), 0);

    // Whoever asked is gone by the time the answer comes.
    uint64_t slow = make(1, "slow", S_IFREG | 0644);
    killed_in("slow", 0);
    inval_entry(1, "slow");
    test_check_eq("a LOOKUP nobody waited for is given back", left(slow), 0);
    uint64_t slow2 = make(1, "slow2", S_IFREG | 0644);
    test_check_eq("a file", look("slow2"), 0);
    killed_in("slow2", 1);
    test_check_eq("an UNLINK nobody waited for shows", look("slow2"), ENOENT);
    test_check_eq("and lets it go", left(slow2), 0);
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
    if (t == MAP_FAILED || mkdtemp(root) == NULL)
        return 2;
    pid_t pid = start(FOREVER, 0);
    if (pid < 0) {
        printf("fuse_names: SKIP (no FUSE mount: %s)\n", strerror(errno));
        rmdir(root);
        return 0;
    }
    believed();
    stop(pid);

    pid = start(FOREVER, 0);
    told();
    stop(pid);

    listen_elsewhere();
    pid = start(FOREVER, 0);
    believed();
    stop(pid);

    // More names than are kept: some go, none is given back twice.
    pid = start(FOREVER, 0);
    char name[32];
    int wrong = 0;
    for (int i = 0; i < CROWD; i++) {
        snprintf(name, sizeof(name), "crowd%d", i);
        wrong += look(name) != 0 || st.st_ino != (ino_t) (CROWD_NODE + i);
    }
    test_check_eq("a crowd of files", wrong, 0);
    test_check(look("crowd0") == 0 && st.st_ino == CROWD_NODE, "and the first is still found");
    test_check(t->crowd > 0 && t->crowd <= CROWD + 1, "%d of them held", (int) t->crowd);
    stop(pid);

    // Nothing may be believed, and everything is held all the same.
    pid = start(0, 0);
    uint64_t f = make(1, "f", S_IFREG | 0644);
    watch("f");
    look("f");
    int once = t->looked;
    t->node[f].size = 9;
    test_check(look("f") == 0 && st.st_size == 9 && t->looked > once, "with no time given it is asked each time");
    usleep(100000);
    test_check(t->node[f].lookups > 0, "and held: %d", (int) t->node[f].lookups);
    stop(pid);

    pid = start(0, 300000000);
    f = make(1, "f", S_IFREG | 0644);
    look("f");
    t->node[f].size = 9;
    usleep(400000);
    test_check(look("f") == 0 && st.st_size == 9, "a time that has passed has it asked again, size %ld", (long) st.st_size);
    stop(pid);
    rmdir(root);
    return finish_suite("fuse_names");
}
