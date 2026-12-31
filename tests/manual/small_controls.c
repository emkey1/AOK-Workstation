// The small controls of ioctl, fcntl and prctl that a sweep against Linux 6.18
// found refused: a file's block size and space, reflinks, the older terminal
// calls (also on a pty's master), TIOCSTI, sockatmark, SIOCOUTQNSD, whether an
// open made its file, write hints, PR_SET_MDWE (systemd's
// MemoryDenyWriteExecute=) and PR_SET_IO_FLUSHER.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pty.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include "test_common.h"

struct old_termio {
    unsigned short iflag, oflag, cflag, lflag;
#if defined(__powerpc64__)
    unsigned char line, cc[10];
#else
    unsigned char line, cc[8];
#endif
};
// TCGETA, and what sets it: now, once written, and with the input dropped.
#if defined(__powerpc64__)
#define TCGETA_N _IOR('t', 23, struct old_termio)
static const unsigned long tcseta[] = {_IOW('t', 24, struct old_termio),
    _IOW('t', 25, struct old_termio), _IOW('t', 28, struct old_termio)};
#else
#define TCGETA_N 0x5405
static const unsigned long tcseta[] = {0x5406, 0x5407, 0x5408};
#endif
#define FIGETBSZ_N 0x2
#define FIOQSIZE_N 0x5460
#define FICLONE_N _IOW(0x94, 9, int)   // powerpc spells it another way
#define F_CREATED_QUERY_N 1028
#define F_GET_RW_HINT_N 1035
#define F_SET_RW_HINT_N 1036
#define SIOCOUTQNSD_N 0x894b

static int ran(int rc) {
    return rc < 0 ? -errno : rc;
}

static void files(void) {
    char path[] = "/tmp/small-controls-XXXXXX";
    int fd = mkstemp(path);
    test_check(write(fd, "0123456789", 10) == 10, "write");
    fsync(fd);
    struct stat st;
    int block = 0;
    int64_t space = -1;
    test_check(ioctl(fd, FIGETBSZ_N, &block) == 0 && fstat(fd, &st) == 0 && block == st.st_blksize,
        "FIGETBSZ of a file: %d, st_blksize %ld", block, (long) st.st_blksize);
    int rc = ran(ioctl(fd, FIOQSIZE_N, &space));
    test_check(rc == 0 && space == (int64_t) st.st_blocks * 512, "FIOQSIZE: %d, %lld for %lld blocks", rc, (long long) space, (long long) st.st_blocks);
    int dir = open("/tmp", O_RDONLY | O_DIRECTORY), null = open("/dev/null", O_RDWR), sock = socket(AF_INET, SOCK_DGRAM, 0);
    int p[2];
    test_check(pipe(p) == 0, "pipe");
    test_check(ioctl(dir, FIOQSIZE_N, &space) == 0, "FIOQSIZE of a directory");
    test_check(ran(ioctl(null, FIOQSIZE_N, &space)) == -ENOTTY, "FIOQSIZE of a device");
    int fds[] = {dir, null, sock, p[0]};
    for (int i = 0; i < 4; i++) {
        block = 0;
        rc = ran(ioctl(fds[i], FIGETBSZ_N, &block));
        test_check(rc == 0 && block >= 512, "FIGETBSZ %d: %d, %d", i, rc, block);
    }
    test_check(ran(ioctl(fd, FIGETBSZ_N, (void *) 8)) == -EFAULT, "FIGETBSZ to a bad address");
    // Reflinks: each refusal has its name. (A filesystem that shares blocks
    // would take the first.)
    char path2[] = "/tmp/small-controls-XXXXXX";
    int fd2 = mkstemp(path2);
    rc = ran(ioctl(fd2, FICLONE_N, fd));
    test_check(rc == -EOPNOTSUPP || rc == 0, "FICLONE: %d", rc);
    rc = ran(ioctl(fd2, FICLONE_N, 987));
    test_check(rc == -EBADF, "FICLONE from no file: %d", rc);
    rc = ran(ioctl(fd2, FICLONE_N, dir));
    test_check(rc == -EISDIR, "FICLONE from a directory: %d", rc);
    rc = ran(ioctl(fd2, FICLONE_N, p[0]));
    test_check(rc == -EXDEV, "FICLONE from a pipe: %d", rc);

    // Whether this open made the file.
    unlink(path2);
    int made = open(path2, O_CREAT | O_RDWR, 0600), again = open(path2, O_CREAT | O_RDWR, 0600);
    rc = ran(fcntl(made, F_CREATED_QUERY_N, 0));
    test_check(rc == 1, "F_CREATED_QUERY of the maker: %d", rc);
    rc = ran(fcntl(again, F_CREATED_QUERY_N, 0));
    test_check(rc == 0, "F_CREATED_QUERY of the second: %d", rc);

    uint64_t hint = 99;
    test_check(fcntl(made, F_GET_RW_HINT_N, &hint) == 0 && hint == 0, "a file's write hint: %llu", (unsigned long long) hint);
    hint = 3;
    rc = ran(fcntl(made, F_SET_RW_HINT_N, &hint));
    test_check(rc == 0, "F_SET_RW_HINT: %d", rc);
    hint = 99;
    test_check(fcntl(again, F_GET_RW_HINT_N, &hint) == 0 && hint == 3, "the hint is the file's: %llu", (unsigned long long) hint);
    hint = 6;
    rc = ran(fcntl(made, F_SET_RW_HINT_N, &hint));
    test_check(rc == -EINVAL, "a hint there is not: %d", rc);
    rc = ran(fcntl(made, F_SET_RW_HINT_N, (void *) 8));
    test_check(rc == -EFAULT, "a hint at a bad address: %d", rc);
    if (sizeof(long) == 8) {
        struct flock lock = {.l_type = F_WRLCK};
        rc = ran((int) syscall(SYS_fcntl, made, 13, &lock));
        test_check(rc == -EINVAL, "F_SETLK64 of a 64-bit program: %d", rc);
        test_check(fcntl(made, F_SETLK, &lock) == 0, "F_SETLK");
    }
    unlink(path);
    unlink(path2);
    close(fd), close(fd2), close(made), close(again), close(dir), close(null), close(sock), close(p[0]), close(p[1]);
}

static void terminal(void) {
    int m, s;
    if (openpty(&m, &s, NULL, NULL, NULL) < 0) {
        test_check(0, "openpty: %s", strerror(errno));
        return;
    }
    int ends[] = {s, m};
    for (int i = 0; i < 2; i++) {
        int f = ends[i], v = 77, rc;
        const char *name = i ? "master" : "slave";
        struct old_termio old, back;
        struct termios t;
        memset(&old, 0xee, sizeof(old));
        rc = ran(ioctl(f, TCGETA_N, &old));
        test_check(rc == 0, "%s: TCGETA %d", name, rc);
        tcgetattr(s, &t);
        test_check(old.iflag == (unsigned short) t.c_iflag && old.lflag == (unsigned short) t.c_lflag && old.cc[VINTR] == t.c_cc[VINTR] && old.cc[VEOF] == t.c_cc[VEOF],
            "%s: TCGETA's answer", name);
        for (int k = 0; k < 3; k++) {
            unsigned long n = tcseta[k];
            old.lflag ^= ECHO;
            rc = ran(ioctl(f, n, &old));
            test_check(rc == 0, "%s: %#lx %d", name, n, rc);
            test_check(ioctl(f, TCGETA_N, &back) == 0 && back.lflag == old.lflag, "%s: %#lx kept", name, n);
        }
        old.lflag ^= ECHO;
        ioctl(f, tcseta[0], &old);
        test_check(ioctl(f, TIOCGETD, &v) == 0 && v == 0, "%s: TIOCGETD %d", name, v);
        v = 0;
        rc = ran(ioctl(f, TIOCSETD, &v));
        test_check(rc == 0, "%s: TIOCSETD %d", name, rc);
        v = 4711;
        rc = ran(ioctl(f, TIOCSETD, &v));
        test_check(rc == -EINVAL, "%s: TIOCSETD of none %d", name, rc);
        rc = ran(ioctl(f, TCSBRKP, 0));
        test_check(rc == 0, "%s: TCSBRKP %d", name, rc);
        rc = ran(ioctl(f, TIOCSBRK, 0));
        test_check(rc == 0 && ioctl(f, TIOCCBRK, 0) == 0, "%s: TIOCSBRK %d", name, rc);
        v = 1;
        rc = ran(ioctl(f, TIOCSSOFTCAR, &v));
        test_check(rc == 0, "%s: TIOCSSOFTCAR %d", name, rc);
        v = 0;
        tcgetattr(s, &t);
        test_check(ioctl(f, TIOCGSOFTCAR, &v) == 0 && v == 1 && (t.c_cflag & CLOCAL), "%s: TIOCGSOFTCAR %d", name, v);
        v = 0;
        ioctl(f, TIOCSSOFTCAR, &v);
        test_check(ioctl(f, TIOCGSOFTCAR, &v) == 0 && v == 0, "%s: soft carrier off %d", name, v);
    }
    if (geteuid() == 0) {
        const char *typed = "ok\n";
        int rc = 0;
        for (const char *c = typed; *c; c++)
            rc |= ran(ioctl(s, TIOCSTI, c));
        char got[8] = "";
        int n = 0;
        ioctl(s, FIONREAD, &n);
        test_check(rc == 0 && n == 3 && read(s, got, sizeof(got)) == 3 && memcmp(got, "ok\n", 3) == 0, "TIOCSTI: %d, %d, %s", rc, n, got);
    }
    close(m), close(s);
}

static void sockets(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0), v = 9;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    if (bind(l, (void *) &a, len) < 0 || listen(l, 1) < 0 || getsockname(l, (void *) &a, &len) < 0 || connect(c, (void *) &a, len) < 0) {
        test_check(0, "a connection: %s", strerror(errno));
        return;
    }
    int s = accept(l, NULL, NULL), rc;
    rc = ran(ioctl(s, SIOCATMARK, &v));
    test_check(rc == 0 && v == 0, "SIOCATMARK before: %d, %d", rc, v);
    send(c, "ab", 2, 0);
    send(c, "!", 1, MSG_OOB);
    send(c, "cd", 2, 0);
    usleep(100000);
    char buf[8];
    v = 9;
    test_check(ioctl(s, SIOCATMARK, &v) == 0 && v == 0, "not at the mark yet: %d", v);
    rc = (int) recv(s, buf, sizeof(buf), 0);
    test_check(rc == 2, "a read stops at the mark: %d", rc);
    test_check(ioctl(s, SIOCATMARK, &v) == 0 && v == 1 && sockatmark(s) == 1, "at the mark: %d", v);
    for (int i = 0; i < 50; i++) {
        v = 9;
        if ((rc = ran(ioctl(c, SIOCOUTQNSD_N, &v))) != 0 || v == 0)
            break;
        usleep(10000);
    }
    test_check(rc == 0 && v == 0, "SIOCOUTQNSD once it has gone: %d, %d", rc, v);
    rc = ran(ioctl(u, SIOCATMARK, &v));
    test_check(rc == -ENOTTY, "SIOCATMARK of UDP: %d", rc);
    rc = ran(ioctl(u, SIOCOUTQNSD_N, &v));
    test_check(rc == -ENOTTY, "SIOCOUTQNSD of UDP: %d", rc);
    int un[2];
    test_check(socketpair(AF_UNIX, SOCK_DGRAM, 0, un) == 0, "socketpair");
    rc = ran(ioctl(un[0], SIOCATMARK, &v));
    test_check(rc == -EOPNOTSUPP, "SIOCATMARK of a Unix datagram socket: %d", rc);
    int nl = socket(AF_NETLINK, SOCK_RAW, 0);
    rc = ran(ioctl(nl, SIOCATMARK, &v));
    test_check(rc == -ENOTTY, "an ioctl netlink has not: %d", rc);
    close(nl), close(un[0]), close(un[1]), close(s), close(c), close(l), close(u);
}

// A child's exit status, or 256 + the signal that ended it.
static int child(int (*body)(void)) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0)
        _exit(body());
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFSIGNALED(st) ? 256 + WTERMSIG(st) : WEXITSTATUS(st);
}

#define SET_MDWE 65
#define GET_MDWE 66
#define SET_IO_FLUSHER 57
#define GET_IO_FLUSHER 58

static int grandchild_bits(void) {
    return prctl(GET_MDWE, 0, 0, 0, 0);
}

static int refusing(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *rx = mmap(NULL, (size_t) page * 2, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *rw = mmap(NULL, (size_t) page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (prctl(GET_MDWE, 0, 0, 0, 0) != 0)
        return 1;
    if (prctl(SET_MDWE, 2, 0, 0, 0) != -1 || errno != EINVAL)
        return 2;
    if (prctl(SET_MDWE, 4, 0, 0, 0) != -1 || errno != EINVAL)
        return 3;
    if (prctl(SET_MDWE, 1, 0, 0, 0) != 0 || prctl(SET_MDWE, 1, 0, 0, 0) != 0 || prctl(GET_MDWE, 0, 0, 0, 0) != 1)
        return 4;
    if (prctl(SET_MDWE, 0, 0, 0, 0) != -1 || errno != EPERM)
        return 5;
    if (mmap(NULL, (size_t) page, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED || errno != EACCES)
        return 6;
    if (mprotect(rw, (size_t) page, PROT_READ | PROT_EXEC) != -1 || errno != EACCES)
        return 7;
    if (mprotect(rw, (size_t) page, PROT_READ) != 0)
        return 8;
    // What runs already may go on running, and be written once it does not.
    if (mprotect(rx, (size_t) page * 2, PROT_READ | PROT_EXEC) != 0)
        return 9;
    if (mprotect(rx, (size_t) page, PROT_READ | PROT_WRITE | PROT_EXEC) != -1 || errno != EACCES)
        return 10;
    if (mprotect(rx, (size_t) page, PROT_READ | PROT_WRITE) != 0)
        return 11;
    if (mprotect(rx, (size_t) page * 2, PROT_READ | PROT_EXEC) != -1 || errno != EACCES)
        return 12;
    if (mmap(NULL, (size_t) page, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED)
        return 13;
    if (child(grandchild_bits) != 1)
        return 14;
    return 0;
}

static int not_inherited(void) {
    if (prctl(SET_MDWE, 3, 0, 0, 0) != 0 || prctl(GET_MDWE, 0, 0, 0, 0) != 3)
        return 1;
    return child(grandchild_bits) == 0 ? 0 : 2;
}

static const char *self;
static int across_exec(void) {
    if (prctl(SET_MDWE, 1, 0, 0, 0) != 0)
        return 100;
    execl(self, self, "--bits", (char *) NULL);
    return 101;
}

static int flusher_bits(void) {
    return prctl(GET_IO_FLUSHER, 0, 0, 0, 0);
}
static int flusher(void) {
    if (prctl(GET_IO_FLUSHER, 0, 0, 0, 0) != 0)
        return 1;
    if (prctl(SET_IO_FLUSHER, 2, 0, 0, 0) != -1 || errno != EINVAL)
        return 2;
    if (prctl(SET_IO_FLUSHER, 1, 0, 0, 0) != 0 || prctl(GET_IO_FLUSHER, 0, 0, 0, 0) != 1)
        return 3;
    if (child(flusher_bits) != 1)
        return 4;
    if (prctl(SET_IO_FLUSHER, 0, 0, 0, 0) != 0 || prctl(GET_IO_FLUSHER, 0, 0, 0, 0) != 0)
        return 5;
    if (setresuid(65534, 65534, 65534) != 0)
        return 6;
    if (prctl(GET_IO_FLUSHER, 0, 0, 0, 0) != -1 || errno != EPERM)
        return 7;
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bits") == 0)
        return prctl(GET_MDWE, 0, 0, 0, 0);
    test_init(argc, argv);
    self = "/proc/self/exe";
    files();
    terminal();
    sockets();
    int rc;
    rc = child(refusing);
    test_check(rc == 0, "PR_SET_MDWE: step %d", rc);
    rc = child(not_inherited);
    test_check(rc == 0, "PR_MDWE_NO_INHERIT: step %d", rc);
    rc = child(across_exec);
    test_check(rc == 1, "PR_SET_MDWE across an exec: %d", rc);
    if (geteuid() == 0) {
        rc = child(flusher);
        test_check(rc == 0, "PR_SET_IO_FLUSHER: step %d", rc);
    }
    return finish_suite("small_controls");
}
