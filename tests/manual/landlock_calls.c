// landlock_calls.c -- Landlock: a program giving up rights to files, TCP ports,
// abstract sockets and signals for itself and what it starts. Every answer here
// is Linux 6.18's (ABI 7). Each case runs in a child, since what is given up is
// not given back.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "test_common.h"

struct rs_attr { uint64_t fs, net, scoped; };
struct path_attr { uint64_t access; int32_t fd; } __attribute__((packed));
struct port_attr { uint64_t access, port; };
enum { EXEC = 1, WRITE = 2, READ = 4, READDIR = 8, RMDIR = 0x10, RMFILE = 0x20, MKCHAR = 0x40, MKDIR = 0x80,
       MKREG = 0x100, MKSOCK = 0x200, MKFIFO = 0x400, MKBLK = 0x800, MKSYM = 0x1000, REFER = 0x2000,
       TRUNC = 0x4000, IOCTL_DEV = 0x8000, FS_ALL = 0xffff };
enum { BIND = 1, CONNECT = 2, NET_ALL = 3 };
enum { SCOPE_UNIX = 1, SCOPE_SIGNAL = 2 };
enum { RULE_PATH = 1, RULE_PORT = 2 };

static int create(const void *attr, size_t size, unsigned flags) { return (int) syscall(444, attr, size, flags); }
static int add(int fd, int type, const void *attr, unsigned flags) { return (int) syscall(445, fd, type, attr, flags); }
static int restrict_self(int fd, unsigned flags) { return (int) syscall(446, fd, flags); }

static char base[64];
static const char *at(const char *name) {
    static char paths[8][256];
    static int next;
    char *p = paths[next++ % 8];
    snprintf(p, 256, "%s/%s", base, name);
    return p;
}

static int ruleset(uint64_t fs, uint64_t net, uint64_t scoped) {
    struct rs_attr attr = {fs, net, scoped};
    int fd = create(&attr, sizeof(attr), 0);
    test_check(fd >= 0, "create_ruleset(%#llx, %#llx, %#llx): %s", (long long) fs, (long long) net, (long long) scoped, strerror(errno));
    return fd;
}
static int allow(int rs, const char *path, uint64_t access) {
    struct path_attr attr = {access, open(path, O_PATH | O_CLOEXEC)};
    int ret = add(rs, RULE_PATH, &attr, 0), err = errno;
    if (attr.fd >= 0)
        close(attr.fd);
    errno = err;
    return ret;
}
static int allow_port(int rs, unsigned port, uint64_t access) {
    struct port_attr attr = {access, port};
    return add(rs, RULE_PORT, &attr, 0);
}
static void enforce(int rs) {
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int ret = restrict_self(rs, 0);
    test_check(ret == 0, "restrict_self: %s", strerror(errno));
    close(rs);
}

static void in_child(const char *name, void (*body)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(test_watchdog_secs(20));
        failures_total = 0;
        body();
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    test_check(status == 0, "%s: status %#x", name, status);
}

// errno of opening, 0 if it opened.
static int try_open(const char *path, int flags) {
    int fd = open(path, flags | O_CLOEXEC, 0644);
    if (fd < 0)
        return errno;
    close(fd);
    return 0;
}
#define E(call) ((call) == -1 ? errno : 0)

static void make(const char *name, const char *text) {
    int fd = open(at(name), O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (write(fd, text, strlen(text)) < 0)
        test_check(0, "write %s", name);
    close(fd);
}

// ---- what each call refuses -------------------------------------------------
static void arguments(void) {
    long abi = create(NULL, 0, 1);
    test_check(abi >= 7, "ABI version %ld", abi);
    test_check(create(NULL, 0, 2) >= 0, "errata: %s", strerror(errno));
    struct rs_attr attr = {.fs = READ};
    test_check_errno("version with a size", create(NULL, 8, 1), EINVAL);
    test_check_errno("version with an attr", create(&attr, 0, 1), EINVAL);
    test_check_errno("both flags", create(NULL, 0, 3), EINVAL);
    test_check_errno("flag 4", create(NULL, 0, 4), EINVAL);
    test_check_errno("size 0", create(&attr, 0, 0), EINVAL);
    test_check_errno("size 7", create(&attr, 7, 0), EINVAL);
    test_check_errno("NULL", create(NULL, sizeof(attr), 0), EFAULT);
    test_check_errno("size 4097", create(&attr, 4097, 0), E2BIG);
    int fd = create(&attr, 8, 0);
    test_check(fd >= 0, "size 8: %s", strerror(errno));
    test_check_eq("close on exec", fcntl(fd, F_GETFD), FD_CLOEXEC);
    test_check_eq("status flags", fcntl(fd, F_GETFL) & O_ACCMODE, O_RDWR);
    char c = 0, link[128] = "", name[64];
    test_check_errno("read", read(fd, &c, 1), EINVAL);
    test_check_errno("write", write(fd, &c, 1), EINVAL);
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    if (readlink(name, link, sizeof(link) - 1) > 0)
        test_check(strcmp(link, "anon_inode:[landlock-ruleset]") == 0, "named %s", link);
    char big[4096] = {0};
    memcpy(big, &attr, sizeof(attr));
    int fd2 = create(big, sizeof(big), 0);
    test_check(fd2 >= 0, "zeroes past the end: %s", strerror(errno));
    close(fd2);
    big[100] = 1;
    test_check_errno("something past the end", create(big, sizeof(big), 0), E2BIG);
    attr.fs = 0;
    test_check_errno("handles nothing", create(&attr, sizeof(attr), 0), ENOMSG);
    attr.fs = 1ull << 40;
    test_check_errno("unknown file right", create(&attr, sizeof(attr), 0), EINVAL);
    attr = (struct rs_attr) {.net = 1ull << 40};
    test_check_errno("unknown net right", create(&attr, sizeof(attr), 0), EINVAL);
    attr = (struct rs_attr) {.scoped = 1ull << 40};
    test_check_errno("unknown scope", create(&attr, sizeof(attr), 0), EINVAL);

    struct path_attr path = {READ, open(base, O_PATH)};
    test_check_errno("add_rule flags", add(fd, RULE_PATH, &path, 1), EINVAL);
    test_check_errno("add_rule -1", add(-1, RULE_PATH, &path, 0), EBADF);
    test_check_errno("add_rule to another kind of fd", add(path.fd, RULE_PATH, &path, 0), EBADF);
    int null = open("/dev/null", O_RDWR);
    test_check_errno("add_rule to /dev/null", add(null, RULE_PATH, &path, 0), EBADFD);
    test_check_errno("rule type 0", add(fd, 0, &path, 0), EINVAL);
    test_check_errno("rule type 9", add(fd, 9, &path, 0), EINVAL);
    test_check_errno("rule NULL", add(fd, RULE_PATH, NULL, 0), EFAULT);
    path.access = 0;
    test_check_errno("rule for nothing", add(fd, RULE_PATH, &path, 0), ENOMSG);
    path.access = WRITE;
    test_check_errno("a right not handled", add(fd, RULE_PATH, &path, 0), EINVAL);
    path.access = READ;
    test_check_eq("a rule", add(fd, RULE_PATH, &path, 0), 0);
    test_check_eq("the same again", add(fd, RULE_PATH, &path, 0), 0);
    int dir = path.fd, pfd[2];
    path.fd = -1;
    test_check_errno("rule on -1", add(fd, RULE_PATH, &path, 0), EBADF);
    path.fd = fd;
    test_check_errno("rule on a ruleset", add(fd, RULE_PATH, &path, 0), EBADFD);
    if (pipe(pfd) == 0) {
        path.fd = pfd[0];
        test_check_errno("rule on a pipe", add(fd, RULE_PATH, &path, 0), EBADFD);
    }
    path.fd = null;
    test_check_eq("rule on a device", add(fd, RULE_PATH, &path, 0), 0);
    struct port_attr port = {BIND, 80};
    test_check_errno("port rule where none is handled", add(fd, RULE_PORT, &port, 0), EINVAL);

    int all = ruleset(FS_ALL, NET_ALL, 0);
    test_check_errno("a directory's right on a file", allow(all, at("file"), READDIR), EINVAL);
    test_check_errno("REFER on a file", allow(all, at("file"), REFER | READ), EINVAL);
    test_check_eq("a file's rights on a file", allow(all, at("file"), READ | WRITE | EXEC | TRUNC | IOCTL_DEV), 0);
    test_check_eq("a port", allow_port(all, 80, BIND | CONNECT), 0);
    test_check_eq("port 0", allow_port(all, 0, BIND), 0);
    test_check_errno("port 65536", allow_port(all, 65536, BIND), EINVAL);
    test_check_errno("port rule for nothing", allow_port(all, 80, 0), ENOMSG);
    test_check_errno("port rule for 4", allow_port(all, 80, 4), EINVAL);

    test_check_errno("restrict_self(-1)", restrict_self(-1, 0), EBADF);
    test_check_errno("restrict_self(a device)", restrict_self(null, 0), EBADFD);
    test_check_errno("restrict_self flags", restrict_self(fd, 0x100), EINVAL);
    test_check_errno("restrict_self bad flags and fd", restrict_self(-1, 0x100), EINVAL);
    test_check_eq("restrict_self(-1, subdomains off)", restrict_self(-1, 4), 0);
    test_check_errno("restrict_self(-1, same exec off)", restrict_self(-1, 1), EBADF);
    close(dir);
    // The last: a caller with no privilege has to have given up gaining any.
    if (geteuid() == 0 && setresuid(1000, 1000, 1000) == 0) {
        test_check_errno("without no_new_privs", restrict_self(fd, 0), EPERM);
        test_check_errno("and before the flags", restrict_self(fd, 0x100), EPERM);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        test_check_eq("with it", restrict_self(fd, 0), 0);
    }
}

// ---- files --------------------------------------------------------------------
static void reading(void) {
    int before = open(at("file"), O_RDWR);
    int rs = ruleset(READ | READDIR | WRITE | EXEC, 0, 0);
    allow(rs, at("open"), READ | READDIR);
    allow(rs, at("other"), READ);
    enforce(rs);
    test_check_eq("read in the open directory", try_open(at("open/file"), O_RDONLY), 0);
    test_check_eq("deeper", try_open(at("open/sub/file"), O_RDONLY), 0);
    test_check_eq("write there", try_open(at("open/file"), O_WRONLY), EACCES);
    test_check_eq("read and write", try_open(at("open/file"), O_RDWR), EACCES);
    test_check_eq("list it", try_open(at("open"), O_RDONLY | O_DIRECTORY), 0);
    test_check_eq("the one file", try_open(at("other"), O_RDONLY), 0);
    test_check_eq("read outside", try_open(at("file"), O_RDONLY), EACCES);
    test_check_eq("list outside", try_open(base, O_RDONLY | O_DIRECTORY), EACCES);
    test_check_eq("a path descriptor", try_open(at("file"), O_PATH), 0);
    test_check_eq("missing", try_open(at("missing"), O_RDONLY), ENOENT);
    test_check_eq("through a link in", try_open(at("open/tofile"), O_RDONLY), EACCES);
    test_check_eq("through a link out", try_open(at("toopen"), O_RDONLY), 0);
    test_check_eq("by ..", try_open(at("open/../file"), O_RDONLY), EACCES);
    test_check_eq("a new file", try_open(at("new1"), O_RDONLY | O_CREAT), EACCES);
    struct stat st;
    test_check_eq("which was made all the same", E(stat(at("new1"), &st)), 0);
    test_check_eq("stat", E(stat(at("file"), &st)), 0);
    test_check_eq("access", E(access(at("file"), R_OK)), 0);
    test_check_eq("chdir", E(chdir(base)), 0);
    test_check_eq("chmod", E(chmod(at("file"), 0755)), 0);
    char b[4];
    test_check(read(before, b, 4) == 4, "a file opened before: %s", strerror(errno));
    snprintf(b, 4, "x");
    char self[40];
    snprintf(self, sizeof(self), "/proc/self/fd/%d", before);
    test_check_eq("but not opened again", try_open(self, O_RDONLY), EACCES);
    int p[2];
    if (pipe(p) == 0) {
        snprintf(self, sizeof(self), "/proc/self/fd/%d", p[0]);
        test_check_eq("a pipe is", try_open(self, O_RDONLY), 0);
    }
    char *argv[] = {(char *) "script", NULL};
    test_check_eq("execute", E(execv(at("open/script"), argv)), EACCES);
}

static void executing(void) {
    // Rights to run what is under base and nothing else: the interpreter too.
    int rs = ruleset(EXEC, 0, 0);
    allow(rs, at("open"), EXEC);
    enforce(rs);
    char *argv[] = {(char *) "x", NULL};
    test_check_eq("no right", E(execv(at("script"), argv)), EACCES);
    test_check_eq("the interpreter has none", E(execv(at("open/script"), argv)), EACCES);
    test_check_eq("nor a program", E(execv("/bin/sh", argv)), EACCES);
}

static void exec_needs_read(void) {
    int rs = ruleset(EXEC | READ, 0, 0);
    allow(rs, "/", EXEC);
    enforce(rs);
    char *argv[] = {(char *) "sh", (char *) "-c", (char *) "exit 0", NULL};
    test_check_eq("run without reading", E(execv("/bin/sh", argv)), EACCES);
}

static void inherited(void) {
    int rs = ruleset(READ, 0, 0);
    enforce(rs);
    pid_t pid = fork();
    if (pid == 0)
        _exit(try_open(at("file"), O_RDONLY));
    int status = 0;
    waitpid(pid, &status, 0);
    test_check_eq("a child", WEXITSTATUS(status), EACCES);
}

static void *thread_open(void *arg) {
    int *step = arg;
    __atomic_store_n(step, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(step, __ATOMIC_SEQ_CST) != 2)
        usleep(1000);
    return (void *) (intptr_t) try_open(at("file"), O_RDONLY);
}
static void one_thread(void) {
    int step = 0;
    pthread_t t;
    void *got;
    pthread_create(&t, NULL, thread_open, &step);
    while (__atomic_load_n(&step, __ATOMIC_SEQ_CST) != 1)
        usleep(1000);
    enforce(ruleset(READ, 0, 0));
    __atomic_store_n(&step, 2, __ATOMIC_SEQ_CST);
    pthread_join(t, &got);
    test_check_eq("another thread keeps its rights", (intptr_t) got, 0);
    test_check_eq("this one does not", try_open(at("file"), O_RDONLY), EACCES);
}

static void making(void) {
    int rs = ruleset(MKREG | MKDIR | MKSYM | MKFIFO | MKSOCK | MKCHAR | MKBLK | RMFILE | RMDIR, 0, 0);
    allow(rs, at("open"), MKREG | RMFILE | MKDIR | RMDIR);
    enforce(rs);
    test_check_eq("make a file", try_open(at("open/n"), O_WRONLY | O_CREAT), 0);
    test_check_eq("remove it", E(unlink(at("open/n"))), 0);
    test_check_eq("mknod a file", E(mknod(at("open/n"), S_IFREG | 0600, 0)), 0);
    test_check_eq("remove it again", E(unlink(at("open/n"))), 0);
    test_check_eq("mkdir", E(mkdir(at("open/d"), 0755)), 0);
    test_check_eq("rmdir", E(rmdir(at("open/d"))), 0);
    test_check_eq("symlink", E(symlink("x", at("open/s"))), EACCES);
    test_check_eq("fifo", E(mkfifo(at("open/f"), 0600)), EACCES);
    test_check_eq("make a file outside", try_open(at("n"), O_WRONLY | O_CREAT), EACCES);
    test_check_eq("open one outside", try_open(at("file"), O_WRONLY | O_CREAT), 0);
    test_check_eq("mkdir outside", E(mkdir(at("d"), 0755)), EACCES);
    test_check_eq("mkdir of one there", E(mkdir(at("open"), 0755)), EEXIST);
    test_check_eq("unlink outside", E(unlink(at("file"))), EACCES);
    test_check_eq("unlink nothing", E(unlink(at("missing"))), ENOENT);
    test_check_eq("rmdir outside", E(rmdir(at("empty"))), EACCES);
    if (geteuid() == 0) {
        test_check_eq("a device", E(mknod(at("open/c"), S_IFCHR | 0600, makedev(1, 3))), EACCES);
    }
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    snprintf(un.sun_path, sizeof(un.sun_path), "%.60s/open/sock", base);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    test_check_eq("bind a socket", E(bind(s, (void *) &un, sizeof(un))), EACCES);
    int t = open(at("open"), O_TMPFILE | O_RDWR, 0600);
    test_check(t >= 0 || errno == EOPNOTSUPP, "a nameless file: %s", strerror(errno));
}

static void truncating(void) {
    int before = open(at("file"), O_RDWR);
    int rs = ruleset(TRUNC | WRITE, 0, 0);
    allow(rs, at("open"), WRITE);
    allow(rs, at("trunc"), WRITE | TRUNC);
    enforce(rs);
    test_check_eq("truncate", E(truncate(at("open/file"), 4)), EACCES);
    test_check_eq("O_TRUNC", try_open(at("open/file"), O_WRONLY | O_TRUNC), EACCES);
    int fd = open(at("open/file"), O_WRONLY);
    test_check(fd >= 0, "open to write: %s", strerror(errno));
    test_check_eq("ftruncate of it", E(ftruncate(fd, 4)), EACCES);
    test_check_eq("grow it by fallocate", E(posix_fallocate(fd, 0, 8)), 0);
    test_check_eq("ftruncate of one from before", E(ftruncate(before, 9)), 0);
    test_check_eq("truncate with the right", E(truncate(at("trunc"), 4)), 0);
    test_check_eq("O_TRUNC with it", try_open(at("trunc"), O_WRONLY | O_TRUNC), 0);
    fd = open(at("trunc"), O_WRONLY);
    test_check_eq("ftruncate with it", E(ftruncate(fd, 4)), 0);
    test_check_eq("read-only O_TRUNC", try_open(at("open/file"), O_RDONLY | O_TRUNC), EACCES);
}

// A file with no name left, opened again through /proc: its directory's rights.
static void truncating_deleted(void) {
    int fd = open(at("open/gone"), O_RDWR | O_CREAT, 0644);
    test_check_eq("unlink", E(unlink(at("open/gone"))), 0);
    int rs = ruleset(READ | WRITE | TRUNC, 0, 0);
    allow(rs, at("open"), READ | WRITE);
    allow(rs, "/proc", READ | WRITE);
    enforce(rs);
    char again[64];
    snprintf(again, sizeof(again), "/proc/self/fd/%d", fd);
    test_check_eq("truncate by a descriptor from before", E(ftruncate(fd, 1)), 0);
    test_check_eq("open again, truncating", try_open(again, O_RDWR | O_TRUNC), EACCES);
    int fd2 = open(again, O_RDWR);
    test_check(fd2 >= 0, "open again: %s", strerror(errno));
    test_check_eq("truncate by that", E(ftruncate(fd2, 1)), EACCES);
    test_check_eq("write to it", (int) write(fd2, "ab", 2), 2);
}

static void device_ioctls(void) {
    int before = open("/dev/ptmx", O_RDWR | O_NOCTTY), n = 0;
    enforce(ruleset(IOCTL_DEV, 0, 0));
    int fd = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    test_check(before >= 0 && fd >= 0, "open: %s", strerror(errno));
    test_check_eq("an ioctl", E(ioctl(fd, TIOCGPTN, &n)), EACCES);
    test_check_eq("an unknown one", E(ioctl(fd, 0x12345678, &n)), EACCES);
    // (On powerpc these two are converted on the way in, and were let through.)
    struct termios t;
    test_check_eq("tcgetattr", E(tcgetattr(fd, &t)), EACCES);
    memset(&t, 0, sizeof(t));
    test_check_eq("tcsetattr", E(tcsetattr(fd, TCSANOW, &t)), EACCES);
    test_check_eq("FIONBIO", E(ioctl(fd, FIONBIO, &n)), 0);
    test_check_eq("FIOCLEX", E(ioctl(fd, FIOCLEX)), 0);
    test_check_eq("on one from before", E(ioctl(before, TIOCGPTN, &n)), 0);
    fd = open(at("file"), O_RDONLY);
    test_check_eq("on a file", E(ioctl(fd, FIONREAD, &n)), 0);
}

static void renaming_same_dir(void) {
    int rs = ruleset(READ, 0, 0);
    allow(rs, "/", READ);
    enforce(rs);
    // Whatever a ruleset handles, moving between directories is refused until
    // REFER is given, and refused as if they were two filesystems.
    test_check_eq("in one directory", E(rename(at("open/a"), at("open/b"))), 0);
    test_check_eq("and back", E(rename(at("open/b"), at("open/a"))), 0);
    test_check_eq("to another", E(rename(at("open/a"), at("two/a"))), EXDEV);
    test_check_eq("link in one directory", E(link(at("open/a"), at("open/l"))), 0);
    test_check_eq("link to another", E(link(at("open/a"), at("two/l"))), EXDEV);
    unlink(at("open/l"));
}

static void renaming(void) {
    int rs = ruleset(REFER | MKREG | RMFILE | READ | WRITE, 0, 0);
    allow(rs, at("open"), REFER | MKREG | RMFILE | READ);
    allow(rs, at("two"), REFER | MKREG | RMFILE | READ);
    allow(rs, at("more"), REFER | MKREG | RMFILE | READ | WRITE);
    allow(rs, at("less"), REFER | READ);
    allow(rs, at("noref"), MKREG | RMFILE | READ);
    enforce(rs);
    test_check_eq("between equals", E(rename(at("open/a"), at("two/a"))), 0);
    test_check_eq("and back", E(rename(at("two/a"), at("open/a"))), 0);
    test_check_eq("to where it could be written", E(rename(at("open/a"), at("more/a"))), EXDEV);
    test_check_eq("from there", E(rename(at("more/m"), at("open/m"))), 0);
    test_check_eq("to where none can be made", E(rename(at("open/a"), at("less/a"))), EACCES);
    test_check_eq("to where there is no REFER", E(rename(at("open/a"), at("noref/a"))), EXDEV);
    test_check_eq("from where there is none", E(rename(at("noref/n"), at("open/n"))), EXDEV);
    test_check_eq("link between equals", E(link(at("open/a"), at("two/l"))), 0);
    test_check_eq("unlink it", E(unlink(at("two/l"))), 0);
    test_check_eq("link to more", E(link(at("open/a"), at("more/l"))), EXDEV);
    test_check_eq("rename in one directory", E(rename(at("open/a"), at("open/b"))), 0);
    test_check_eq("in one that allows no making", E(rename(at("less/x"), at("less/y"))), EACCES);
    test_check_eq("a directory, where making one is not handled", E(rename(at("open/sub"), at("two/sub"))), 0);
    test_check_eq("nothing", E(rename(at("open/none"), at("two/none"))), ENOENT);
    test_check_eq("exchange", E((int) syscall(SYS_renameat2, AT_FDCWD, at("open/b"), AT_FDCWD, at("two/t"), 2)), 0);
    test_check_eq("exchange with more", E((int) syscall(SYS_renameat2, AT_FDCWD, at("open/b"), AT_FDCWD, at("more/z"), 2)), EXDEV);
}

static void layers(void) {
    int rs = ruleset(READ | WRITE, 0, 0);
    allow(rs, at("open"), READ | WRITE);
    enforce(rs);
    test_check_eq("one: write", try_open(at("open/file"), O_WRONLY), 0);
    rs = ruleset(WRITE, 0, 0);
    allow(rs, at("open/sub"), WRITE);
    enforce(rs);
    test_check_eq("two: write", try_open(at("open/file"), O_WRONLY), EACCES);
    test_check_eq("two: read", try_open(at("open/file"), O_RDONLY), 0);
    test_check_eq("two: write below", try_open(at("open/sub/file"), O_WRONLY), 0);
    rs = ruleset(READ | WRITE, 0, 0);
    allow(rs, "/", READ | WRITE);
    enforce(rs);
    test_check_eq("three gives nothing back", try_open(at("file"), O_RDONLY), EACCES);
    for (int i = 3; i < 16; i++)
        test_check_eq("another layer", restrict_self(ruleset(EXEC, 0, 0), 0), 0);
    test_check_errno("a seventeenth", restrict_self(ruleset(EXEC, 0, 0), 0), E2BIG);
}

// A right given in two pieces, at two levels.
static void pieces(void) {
    int rs = ruleset(READ | WRITE, 0, 0);
    allow(rs, at("open"), READ);
    allow(rs, at("open/sub"), WRITE);
    int later = ruleset(READ, 0, 0);
    enforce(rs);
    test_check_eq("both", try_open(at("open/sub/file"), O_RDWR), 0);
    test_check_eq("one", try_open(at("open/file"), O_RDWR), EACCES);
    // What is added to a ruleset after it was put in force changes nothing.
    test_check_eq("a rule after", allow(later, at("open"), READ), 0);
}

static void after_rename(void) {
    int rs = ruleset(READ, 0, 0);
    allow(rs, at("moving"), READ);
    fflush(stdout);
    int p[2], q[2];
    if (pipe(p) != 0 || pipe(q) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        enforce(rs);
        int first = try_open(at("moving/file"), O_RDONLY);
        if (write(p[1], "x", 1) != 1 || read(q[0], &c, 1) != 1)
            _exit(9);
        test_check_eq("before", first, 0);
        test_check_eq("the directory renamed", try_open(at("moved/file"), O_RDONLY), 0);
        test_check_eq("a new one with its name", try_open(at("moving/file"), O_RDONLY), EACCES);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    char c;
    if (read(p[0], &c, 1) == 1) {
        rename(at("moving"), at("moved"));
        mkdir(at("moving"), 0755);
        make("moving/file", "new");
        if (write(q[1], "x", 1) != 1)
            test_check(0, "tell the child");
    }
    int status = -1;
    waitpid(pid, &status, 0);
    test_check_eq("the child", status, 0);
}

static void mounts(void) {
    if (geteuid() != 0 || syscall(SYS_unshare, 0x00020000) != 0)
        return;
    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
    test_check_eq("a mount before", E(mount("tmpfs", at("empty"), "tmpfs", 0, NULL)), 0);
    test_check_eq("a bind", E(mount(at("open"), at("two"), NULL, MS_BIND, NULL)), 0);
    make("empty/file", "over");
    int rs = ruleset(READ, 0, 0);
    allow(rs, base, READ);
    int fs = (int) syscall(430, "tmpfs", 0);
    enforce(rs);
    test_check_eq("a rule above a mount point", try_open(at("empty/file"), O_RDONLY), 0);
    test_check_eq("through a bind", try_open(at("two/file"), O_RDONLY), 0);
    test_check_errno("mount", mount("tmpfs", at("open"), "tmpfs", 0, NULL), EPERM);
    test_check_errno("bind", mount(at("open"), at("less"), NULL, MS_BIND, NULL), EPERM);
    test_check_errno("remount", mount(NULL, at("empty"), NULL, MS_REMOUNT, NULL), EPERM);
    test_check_errno("umount", umount(at("empty")), EPERM);
    test_check_errno("pivot_root", syscall(SYS_pivot_root, at("empty"), at("empty")), EPERM);
    test_check_errno("umount of nothing", umount(at("missing")), ENOENT);
    if (fs >= 0) {
        test_check_eq("fsconfig", E((int) syscall(431, fs, 6, NULL, NULL, 0)), 0);
        int m = (int) syscall(432, fs, 0, 0);
        test_check(m >= 0, "fsmount: %s", strerror(errno));
        test_check_errno("move_mount", syscall(429, m, "", AT_FDCWD, at("open"), 4), EPERM);
    }
    int tree = (int) syscall(428, AT_FDCWD, at("open"), 1);
    test_check(tree >= 0, "open_tree: %s", strerror(errno));
}

// A bind of a directory whose own place has no right.
static void bind_source(void) {
    if (geteuid() != 0 || syscall(SYS_unshare, 0x00020000) != 0)
        return;
    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
    mount(at("open"), at("two"), NULL, MS_BIND, NULL);
    int rs = ruleset(READ, 0, 0);
    allow(rs, at("open"), READ);
    enforce(rs);
    test_check_eq("the same directory by its other name", try_open(at("two/file"), O_RDONLY), 0);
    test_check_eq("and below it", try_open(at("two/sub/file"), O_RDONLY), 0);
}

// A rule holds on the filesystems a program does not think of as files, too,
// and keeps none of them mounted.
static void other_filesystems(void) {
    int rs = ruleset(READ | WRITE | READDIR, 0, 0);
    allow(rs, "/proc", READ | READDIR);
    allow(rs, "/dev/null", READ | WRITE);
    pid_t pid = fork();
    if (pid == 0) {
        enforce(rs);
        test_check_eq("/proc", try_open("/proc", O_RDONLY | O_DIRECTORY), 0);
        test_check_eq("/proc/self/status", try_open("/proc/self/status", O_RDONLY), 0);
        test_check_eq("/proc/self/fd", try_open("/proc/self/fd", O_RDONLY | O_DIRECTORY), 0);
        test_check_eq("/proc/self/comm to write", try_open("/proc/self/comm", O_WRONLY), EACCES);
        test_check_eq("/dev/null", try_open("/dev/null", O_RDWR), 0);
        test_check_eq("/dev/zero", try_open("/dev/zero", O_RDONLY), EACCES);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    test_check_eq("the child", status, 0);

    if (geteuid() != 0 || syscall(SYS_unshare, 0x00020000) != 0)
        return;
    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
    test_check_eq("mount", E(mount("none", at("two"), "tmpfs", 0, NULL)), 0);
    make("two/file", "x");
    rs = ruleset(READ, 0, 0);
    allow(rs, at("two"), READ);
    allow(rs, at("two/file"), READ);
    test_check_eq("unmount what a ruleset names", E(umount(at("two"))), 0);
    test_check_eq("mount another", E(mount("none", at("two"), "tmpfs", 0, NULL)), 0);
    make("two/file", "x");
    enforce(rs);
    test_check_eq("which is not the one named", try_open(at("two/file"), O_RDONLY), EACCES);
}

static void no_file_rights(void) {
    // A ruleset with nothing about files leaves mounts and renames alone.
    enforce(ruleset(0, BIND, 0));
    test_check_eq("rename to another directory", E(rename(at("open/a"), at("two/a"))), 0);
    test_check_eq("and back", E(rename(at("two/a"), at("open/a"))), 0);
    test_check_eq("open", try_open(at("file"), O_RDWR), 0);
    if (geteuid() == 0 && syscall(SYS_unshare, 0x00020000) == 0)
        test_check_eq("mount", E(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL)), 0);
}

// ---- processes ------------------------------------------------------------------
static int peek(pid_t pid) {
    char c;
    struct iovec l = {&c, 1}, r = {base, 1};
    return E((int) syscall(SYS_process_vm_readv, pid, &l, 1, &r, 1, 0));
}
static void tracing(void) {
    pid_t outside = fork();
    if (outside == 0) { pause(); _exit(0); }
    enforce(ruleset(READ, 0, 0));
    pid_t inside = fork();
    if (inside == 0) { pause(); _exit(0); }
    pid_t deeper = fork();
    int p[2];
    if (pipe(p) != 0)
        return;
    if (deeper == 0) {
        enforce(ruleset(WRITE, 0, 0));
        if (write(p[1], "x", 1) != 1)
            _exit(1);
        pause();
        _exit(0);
    }
    usleep(50000);
    test_check_eq("attach to one outside", E((int) ptrace(PTRACE_ATTACH, outside, 0, 0)), EPERM);
    test_check_eq("read one outside", peek(outside), EPERM);
    test_check_eq("read one inside", peek(inside), 0);
    test_check_eq("read one deeper", peek(deeper), 0);
    test_check_eq("signal one outside", E(kill(outside, 0)), 0);
    kill(outside, SIGKILL); kill(inside, SIGKILL); kill(deeper, SIGKILL);
    while (wait(NULL) > 0) {}
    pid_t traced = fork();
    if (traced == 0) {
        enforce(ruleset(WRITE, 0, 0));
        _exit(E((int) ptrace(PTRACE_TRACEME, 0, 0, 0)));
    }
    int status = 0;
    waitpid(traced, &status, 0);
    test_check_eq("traced by the parent, from deeper", status, 0);
}

static void signals(void) {
    pid_t outside = fork();
    if (outside == 0) { pause(); _exit(0); }
    pid_t me = getpid();
    int pidfd = (int) syscall(434, outside, 0);
    enforce(ruleset(0, 0, SCOPE_SIGNAL));
    pid_t inside = fork();
    if (inside == 0) {
        test_check_eq("the one that made us", E(kill(me, 0)), 0);
        fflush(stdout);
        if (failures_total)
            _exit(1);
        pause();
        _exit(0);
    }
    pid_t deeper = fork();
    if (deeper == 0) {
        enforce(ruleset(0, 0, SCOPE_SIGNAL));
        test_check_eq("from deeper", E(kill(me, 0)), EPERM);
        test_check_eq("itself", E(kill(getpid(), 0)), 0);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status = -1;
    waitpid(deeper, &status, 0);
    test_check_eq("deeper", status, 0);
    test_check_eq("one outside", E(kill(outside, SIGTERM)), EPERM);
    test_check_eq("with 0", E(kill(outside, 0)), EPERM);
    test_check_eq("by descriptor", E((int) syscall(424, pidfd, SIGTERM, NULL, 0)), EPERM);
    test_check_eq("tgkill", E((int) syscall(SYS_tgkill, outside, outside, SIGTERM)), EPERM);
    test_check_eq("one inside", E(kill(inside, SIGKILL)), 0);
    waitpid(inside, &status, 0);
    test_check_eq("which it got", status, SIGKILL);
    // Not reachable from here; its parent's death signal is not either.
    test_check_eq("still there", waitpid(outside, NULL, WNOHANG), 0);
}
static pid_t left_over;
static void signals_group(void) {
    setpgid(0, 0);
    left_over = fork();
    if (left_over == 0) {
        alarm(3);
        pause();
        _exit(0);
    }
    enforce(ruleset(0, 0, SCOPE_SIGNAL));
    signal(SIGUSR1, SIG_IGN);
    test_check_eq("a group with one it may signal", E(kill(0, SIGUSR1)), 0);
    usleep(20000);
    test_check_eq("and the other lived", waitpid(left_over, NULL, WNOHANG), 0);
    test_check_eq("a group with none", E(kill(left_over, 9)), EPERM);
}

// ---- sockets --------------------------------------------------------------------
static int listen_on(int type, unsigned short *port) {
    int s = socket(AF_INET, type, 0);
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(in);
    if (bind(s, (void *) &in, sizeof(in)) != 0 || (type == SOCK_STREAM && listen(s, 4) != 0))
        return -1;
    getsockname(s, (void *) &in, &len);
    *port = ntohs(in.sin_port);
    return s;
}
static int try_net(int family, int type, bool is_bind, unsigned short port) {
    int s = socket(family, type, 0);
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 in6 = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    void *sa = family == AF_INET ? (void *) &in : (void *) &in6;
    socklen_t len = family == AF_INET ? sizeof(in) : sizeof(in6);
    int ret = s < 0 ? errno : E(is_bind ? bind(s, sa, len) : connect(s, sa, len));
    close(s);
    return ret;
}
static void ports(void) {
    unsigned short yes, no, udp;
    int a = listen_on(SOCK_STREAM, &yes), b = listen_on(SOCK_STREAM, &no), u = listen_on(SOCK_DGRAM, &udp);
    if (a < 0 || b < 0 || u < 0) {
        printf("  (no loopback: ports not tested)\n");
        return;
    }
    int free_port = socket(AF_INET, SOCK_STREAM, 0);
    int rs = ruleset(0, NET_ALL, 0);
    allow_port(rs, yes, CONNECT);
    allow_port(rs, 0, BIND);
    enforce(rs);
    test_check_eq("connect", try_net(AF_INET, SOCK_STREAM, false, yes), 0);
    test_check_eq("connect to another port", try_net(AF_INET, SOCK_STREAM, false, no), EACCES);
    test_check_eq("bind to it", try_net(AF_INET, SOCK_STREAM, true, no), EACCES);
    test_check_eq("bind to any", try_net(AF_INET, SOCK_STREAM, true, 0), 0);
    test_check_eq("IPv6", try_net(AF_INET6, SOCK_STREAM, false, no), EACCES);
    test_check_eq("UDP", try_net(AF_INET, SOCK_DGRAM, false, no), 0);
    test_check_eq("bind UDP", try_net(AF_INET, SOCK_DGRAM, true, 0), 0);
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons(no), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    test_check_eq("a socket from before", E(connect(free_port, (void *) &in, sizeof(in))), EACCES);
    test_check_eq("a short address", E(connect(free_port, (void *) &in, 1)), EINVAL);
    test_check_eq("a shorter one than AF_INET's", E(connect(free_port, (void *) &in, 8)), EINVAL);
    in.sin_family = AF_UNSPEC;
    test_check_eq("AF_UNSPEC, to disconnect", E(connect(free_port, (void *) &in, sizeof(in))), 0);
    in.sin_family = AF_INET6;
    test_check_eq("the other family", E(connect(free_port, (void *) &in, sizeof(in))), EINVAL);
}

static int abstract(int type, const char *name, bool is_bind) {
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    snprintf(un.sun_path + 1, sizeof(un.sun_path) - 1, "%s", name);
    socklen_t len = (socklen_t) (offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
    int s = socket(AF_UNIX, type, 0);
    if (is_bind) {
        if (bind(s, (void *) &un, len) != 0 || (type == SOCK_STREAM && listen(s, 4) != 0))
            return -1;
        return s;
    }
    int ret = E(connect(s, (void *) &un, len));
    close(s);
    return ret;
}
static void unix_scope(void) {
    char out[40], outd[40], in[40], path[100];
    snprintf(out, sizeof(out), "ll-out-%d", getpid());
    snprintf(outd, sizeof(outd), "ll-outd-%d", getpid());
    snprintf(in, sizeof(in), "ll-in-%d", getpid());
    int a = abstract(SOCK_STREAM, out, true), b = abstract(SOCK_DGRAM, outd, true);
    test_check(a >= 0 && b >= 0, "listen: %s", strerror(errno));
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    snprintf(path, sizeof(path), "%s/sock", base);
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", path);
    int p = socket(AF_UNIX, SOCK_STREAM, 0);
    test_check(bind(p, (void *) &un, sizeof(un)) == 0 && listen(p, 1) == 0, "a named one: %s", strerror(errno));
    int connected = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un dg = {.sun_family = AF_UNIX};
    snprintf(dg.sun_path + 1, sizeof(dg.sun_path) - 1, "%s", outd);
    socklen_t dlen = (socklen_t) (offsetof(struct sockaddr_un, sun_path) + 1 + strlen(outd));
    test_check_eq("connect before", E(connect(connected, (void *) &dg, dlen)), 0);
    enforce(ruleset(0, 0, SCOPE_UNIX));
    test_check_eq("one from outside", abstract(SOCK_STREAM, out, false), EPERM);
    test_check_eq("a datagram one", abstract(SOCK_DGRAM, outd, false), EPERM);
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    test_check_eq("sendto", E((int) sendto(s, "x", 1, 0, (void *) &dg, dlen)), EPERM);
    test_check_eq("send on one connected before", E((int) send(connected, "x", 1, 0)), 0);
    int inside = abstract(SOCK_STREAM, in, true);
    test_check(inside >= 0, "one made inside: %s", strerror(errno));
    test_check_eq("connect to it", abstract(SOCK_STREAM, in, false), 0);
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    test_check_eq("one with a file name", E(connect(c, (void *) &un, sizeof(un))), 0);
    pid_t pid = fork();
    if (pid == 0) {
        test_check_eq("from a child", abstract(SOCK_STREAM, in, false), 0);
        enforce(ruleset(0, 0, SCOPE_UNIX));
        test_check_eq("from deeper", abstract(SOCK_STREAM, in, false), EPERM);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    test_check_eq("the child", status, 0);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (create(NULL, 0, 1) < 0) {
        printf("landlock_calls: %s (%s)\n", errno == EOPNOTSUPP ? "SKIP" : "FAIL", strerror(errno));
        return errno != EOPNOTSUPP;
    }
    strcpy(base, "/tmp/landlock.XXXXXX");
    if (mkdtemp(base) == NULL) {
        printf("landlock_calls: FAIL (mkdtemp: %s)\n", strerror(errno));
        return 1;
    }
    chmod(base, 0755);
    const char *dirs[] = {"open", "open/sub", "two", "more", "less", "noref", "empty", "moving"};
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(*dirs); i++)
        mkdir(at(dirs[i]), 0755);
    const char *files[] = {"file", "other", "trunc", "open/file", "open/sub/file", "open/a", "two/t", "more/m", "more/z",
        "less/x", "noref/n", "moving/file"};
    for (unsigned i = 0; i < sizeof(files) / sizeof(*files); i++)
        make(files[i], "some text");
    make("script", "#!/bin/sh\nexit 0\n");
    make("open/script", "#!/bin/sh\nexit 0\n");
    if (symlink("../file", at("open/tofile")) != 0 || symlink("open/file", at("toopen")) != 0)
        test_check(0, "symlink");

    in_child("arguments", arguments);
    in_child("reading", reading);
    in_child("executing", executing);
    in_child("exec_needs_read", exec_needs_read);
    in_child("inherited", inherited);
    in_child("one_thread", one_thread);
    in_child("making", making);
    in_child("truncating", truncating);
    in_child("truncating_deleted", truncating_deleted);
    in_child("device_ioctls", device_ioctls);
    in_child("renaming_same_dir", renaming_same_dir);
    in_child("no_file_rights", no_file_rights);
    in_child("layers", layers);
    in_child("pieces", pieces);
    in_child("mounts", mounts);
    in_child("bind_source", bind_source);
    in_child("other_filesystems", other_filesystems);
    in_child("renaming", renaming);
    in_child("after_rename", after_rename);
    in_child("tracing", tracing);
    in_child("signals", signals);
    in_child("signals_group", signals_group);
    in_child("ports", ports);
    in_child("unix_scope", unix_scope);

    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -r '%s'", base);
    if (system(cmd) != 0)
        test_check(0, "clean up");
    return finish_suite("landlock_calls");
}
