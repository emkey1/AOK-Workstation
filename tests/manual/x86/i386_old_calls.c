// i386's old system calls: the ones Linux replaced and still answers, for
// programs built long ago. Old statically linked binaries make them, and so does
// diet libc.
//
//   18 28 84      the first stat          48 68 69 73   signal, sgetmask, ssetmask,
//   59 109        the first unames                      sigpending
//   34            nice                    82 89         select and readdir
//   62            ustat                   22            umount
//   16 23 24 46 47 49 50 70 71 80 81 95 138 139 164 165 170 171 182
//                 ids of 16 bits          250 272       fadvise64, fadvise64_64
//
// AOK answered ENOSYS to most of these. Every answer here is what Linux 6.12
// gave a 32-bit program (this passes there). Needs root; skips otherwise.
#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include "../test_common.h"

#define S syscall
static void ok(const char *what, long got, long want) {
    test_check(got == want, "%s: %ld (%s), wanted %ld", what, got, got == -1 ? strerror(errno) : "", want);
}
#define no test_check_errno

static void in_child(const char *what, void (*body)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        failures_total = 0;
        body();
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status;
    test_check(waitpid(pid, &status, 0) == pid && status == 0, "%s: %x", what, status);
}

static int f;

static void test_stat(void) {
    struct {
        uint16_t dev, ino, mode, nlink, uid, gid, rdev, pad;
        uint32_t size, atime, mtime, ctime;
    } o;
    struct stat st;
    stat("f", &st);
    memset(&o, 0x55, sizeof(o));
    ok("stat", S(18, "f", &o), 0);
    test_check(o.dev == (uint16_t) (major(st.st_dev) << 8 | minor(st.st_dev)) && o.ino == (uint16_t) st.st_ino, "dev and ino");
    test_check(o.mode == 0100644 && o.nlink == 1 && o.uid == 0 && o.gid == 0 && o.rdev == 0 && o.pad == 0 && o.size == 5 &&
            o.mtime == (uint32_t) st.st_mtime, "the rest: %o %d %d %d %d %u", o.mode, o.nlink, o.uid, o.gid, o.rdev, o.size);
    ok("stat of a link", S(18, "l", &o), 0);
    ok("  the file", o.mode, 0100644);
    ok("lstat of a link", S(84, "l", &o), 0);
    ok("  the link", o.mode, 0120777);
    ok("fstat", S(28, f, &o), 0);
    ok("  the file", o.mode, 0100644);
    ok("a device", S(18, "/dev/null", &o), 0);
    ok("  its number", o.rdev, 0x103);
    no("no file", S(18, "nope", &o), ENOENT);
    no("a bad path", S(18, 1, &o), EFAULT);
    no("a bad buffer", S(18, "f", 1), EFAULT);
    no("a bad descriptor", S(28, 99, &o), EBADF);
    ok("chown", S(212, "f", 70000, 70001), 0);
    ok("ids over 65535", S(18, "f", &o), 0);
    test_check(o.uid == 65534 && o.gid == 65534, "are nobody's: %d %d", o.uid, o.gid);
    ok("chown back", S(212, "f", 0, 0), 0);
}

static void test_names(void) {
    struct utsname u;
    uname(&u);
    const char *full[] = {u.sysname, u.nodename, u.release, u.version, u.machine};
    char b[400], want[70];
    memset(b, '#', sizeof(b));
    ok("oldolduname", S(59, b), 0);
    for (int i = 0; i < 5; i++) {
        snprintf(want, 9, "%s", full[i]);
        test_check(strcmp(b + 9 * i, want) == 0, "%.9s is %s", b + 9 * i, want);
    }
    test_check(b[45] == '#', "45 bytes");
    memset(b, '#', sizeof(b));
    ok("olduname", S(109, b), 0);
    for (int i = 0; i < 5; i++)
        test_check(strcmp(b + 65 * i, full[i]) == 0, "%.65s is %s", b + 65 * i, full[i]);
    test_check(b[325] == '#', "325 bytes");
    no("to nowhere", S(59, 0), EFAULT);
    no("to nowhere", S(109, 1), EFAULT);
}

static void test_ustat(void) {
    struct stat st;
    stat("/", &st);
    int dev = major(st.st_dev) << 8 | minor(st.st_dev);
    unsigned char b[40];
    memset(b, 0x55, sizeof(b));
    if (major(st.st_dev) < 256 && minor(st.st_dev) < 256) {
        ok("ustat", S(62, dev, b), 0);
        int zero = 0;
        for (int i = 8; i < 20; i++)
            zero |= b[i];
        test_check(zero == 0 && b[20] == 0x55, "20 bytes, and no names");
        no("ustat to nowhere", S(62, dev, 1), EFAULT);
    }
    no("ustat of no device", S(62, 0xfefe, b), EINVAL);
}

static void test_nice(void) {
    ok("nice 5", S(34, 5), 0);
    ok("  5", getpriority(PRIO_PROCESS, 0), 5);
    ok("nice 100", S(34, 100), 0);
    ok("  19", getpriority(PRIO_PROCESS, 0), 19);
    test_check(setuid(1000) == 0, "give up root");
    no("nice -1", S(34, -1), EPERM);
    ok("nice 0", S(34, 0), 0);
}

static volatile sig_atomic_t got;
static void handler(int sig) {
    got = sig;
}
static void test_signal(void) {
    ok("signal", S(48, SIGUSR1, handler), 0);
    ok("again: the last one", S(48, SIGUSR1, handler), (long) handler);
    raise(SIGUSR1);
    ok("it ran", got, SIGUSR1);
    struct sigaction sa;
    sigaction(SIGUSR1, NULL, &sa);
    test_check(sa.sa_handler == SIG_DFL, "once");
    ok("ignore", S(48, SIGUSR2, SIG_IGN), 0);
    ok("default", S(48, SIGUSR2, SIG_DFL), (long) SIG_IGN);
    ok("the last signal", S(48, 64, handler), 0);
    no("one more", S(48, 65, handler), EINVAL);
    no("0", S(48, 0, handler), EINVAL);
    no("-1", S(48, -1, handler), EINVAL);
    no("KILL", S(48, SIGKILL, handler), EINVAL);
    no("STOP", S(48, SIGSTOP, SIG_IGN), EINVAL);
}
static void test_masks(void) {
    ok("sgetmask", S(68), 0);
    ok("ssetmask", S(69, 0x40300), 0);
    ok("without KILL and STOP", S(68), 0x200);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, 40);
    sigprocmask(SIG_BLOCK, &s, NULL);
    ok("sgetmask: the first 32", S(68), 0x200);
    ok("ssetmask", S(69, 0), 0x200);
    sigprocmask(SIG_BLOCK, NULL, &s);
    ok("the rest went too", sigismember(&s, 40), 0);
    sigfillset(&s);
    sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGUSR1);
    raise(40);
    uint32_t m[2] = {0, 0x55555555};
    ok("sigpending", S(73, m), 0);
    test_check(m[0] == 0x200 && m[1] == 0x55555555, "the first 32: %x %x", m[0], m[1]);
    no("sigpending to nowhere", S(73, 1), EFAULT);
}

static void test_select(void) {
    int p[2];
    test_check(pipe(p) == 0, "pipe");
    fd_set r;
    FD_ZERO(&r);
    FD_SET(p[0], &r);
    int32_t tv[2] = {0, 1000};
    uint32_t a[5] = {p[0] + 1, (uint32_t) &r, 0, 0, (uint32_t) tv};
    ok("select times out", S(82, a), 0);
    test_check(!FD_ISSET(p[0], &r), "and clears the set");
    test_check(write(p[1], "x", 1) == 1, "write");
    FD_SET(p[0], &r);
    tv[0] = 1;
    ok("select", S(82, a), 1);
    test_check(FD_ISSET(p[0], &r), "it is ready");
    no("no arguments", S(82, 0), EFAULT);
    a[0] = -1;
    no("-1 descriptors", S(82, a), EINVAL);
    a[0] = p[0] + 1, a[4] = 1;
    no("a bad timeout", S(82, a), EFAULT);
}

static void test_readdir(void) {
    mkdir("d", 0755);
    close(open("d/one", O_CREAT | O_WRONLY, 0600));
    close(open("d/twotwo", O_CREAT | O_WRONLY, 0600));
    int d = open("d", O_RDONLY);
    struct {
        uint32_t ino, off;
        uint16_t len;
        char name[300];
    } e;
    int seen = 0;
    long r;
    no("readdir to nowhere", S(89, d, 1, 1), EFAULT);
    while ((r = S(89, d, &e, 1)) == 1 && seen < 10) {
        char path[320];
        struct stat st;
        snprintf(path, sizeof(path), "d/%s", e.name);
        test_check(lstat(path, &st) == 0 && e.ino == (uint32_t) st.st_ino && e.len == strlen(e.name), "%s: %u, %u", e.name, e.ino, e.len);
        seen++;
        memset(&e, '#', sizeof(e));
    }
    test_check(r == 0 && seen == 4, "four entries and the end: %d, %ld", seen, r);
    no("a file", S(89, f, &e, 1), ENOTDIR);
    no("a bad descriptor", S(89, 99, &e, 1), EBADF);
    close(d);
}

static void owner(const char *what, const char *path, unsigned uid, unsigned gid) {
    struct stat st;
    lstat(path, &st);
    test_check(st.st_uid == uid && st.st_gid == gid, "%s: %u %u, wanted %u %u", what, st.st_uid, st.st_gid, uid, gid);
}
static void ids(const char *what, uid_t r, uid_t e, uid_t s, gid_t a, gid_t b, gid_t c) {
    uid_t u[3];
    gid_t g[3];
    getresuid(u, u + 1, u + 2);
    getresgid(g, g + 1, g + 2);
    test_check(u[0] == r && u[1] == e && u[2] == s && g[0] == a && g[1] == b && g[2] == c, "%s: %u %u %u, %u %u %u", what,
            u[0], u[1], u[2], g[0], g[1], g[2]);
}
static void test_chown(void) {
    ok("chown", S(182, "f", 5, 6), 0);
    owner("both", "f", 5, 6);
    ok("chown 0xffff", S(182, "f", 0xffff, 7), 0);
    owner("leaves it", "f", 5, 7);
    ok("chown -1", S(182, "f", -1, -1), 0);
    owner("too", "f", 5, 7);
    ok("chown 0x10009", S(182, "f", 0x10009, 8), 0);
    owner("is 9", "f", 9, 8);
    ok("fchown", S(95, f, 3, 0xffff), 0);
    owner("fchown", "f", 3, 8);
    ok("lchown", S(16, "l", 11, 12), 0);
    owner("the link", "l", 11, 12);
    owner("not the file", "f", 3, 8);
    ok("chown of the link", S(182, "l", 13, 14), 0);
    owner("the file", "f", 13, 14);
}
static void test_groups(void) {
    gid_t g[3] = {5, 70000, 9};
    test_check(setgroups(3, g) == 0, "setgroups");
    uint16_t b[4] = {85, 85, 85, 85};
    ok("getgroups: how many", S(80, 0, 0), 3);
    ok("getgroups", S(80, 4, b), 3);
    test_check(b[0] == 5 && b[1] == 9 && b[2] == 65534 && b[3] == 85, "in order: %u %u %u %u", b[0], b[1], b[2], b[3]);
    no("room for 2", S(80, 2, b), EINVAL);
    no("to nowhere", S(80, 3, 1), EFAULT);
    b[0] = 77, b[1] = 0xffff;
    no("setgroups with 0xffff", S(81, 2, b), EINVAL);
    ok("setgroups", S(81, 1, b), 0);
    test_check(getgroups(3, g) == 1 && g[0] == 77, "one: %u", g[0]);
    no("setgroups from nowhere", S(81, 2, 1), EFAULT);
    no("too many", S(81, 70000, b), EINVAL);
    ok("setgroups to none", S(81, 0, 0), 0);
}
static void test_get(void) {
    uint16_t a[4] = {85, 85, 85, 85};
    test_check(setresgid(70001, 70002, 70003) == 0 && setresuid(70001, 0, 70003) == 0, "set");
    ok("getuid", S(24), 65534);
    ok("geteuid", S(49), 0);
    ok("getgid", S(47), 65534);
    ok("getegid", S(50), 65534);
    ok("getresuid", S(165, a, a + 1, a + 2), 0);
    test_check(a[0] == 65534 && a[1] == 0 && a[2] == 65534 && a[3] == 85, "%u %u %u %u", a[0], a[1], a[2], a[3]);
    ok("getresgid", S(171, a, a + 1, a + 2), 0);
    test_check(a[0] == 65534 && a[1] == 65534 && a[2] == 65534 && a[3] == 85, "%u %u %u %u", a[0], a[1], a[2], a[3]);
    no("to nowhere", S(165, a, a, 1), EFAULT);
}
static void test_set(void) {
    ok("setresgid", S(170, 3, 4, 5), 0);
    ids("setresgid", 0, 0, 0, 3, 4, 5);
    ok("setresgid", S(170, 0xffff, -1, 6), 0);
    ids("leaves two", 0, 0, 0, 3, 4, 6);
    ok("setregid", S(71, 9, 0xffff), 0);
    ids("setregid", 0, 0, 0, 9, 4, 4);
    ok("setgid", S(46, 20), 0);
    ids("setgid", 0, 0, 0, 20, 20, 20);
    no("setgid 0xffff", S(46, 0xffff), EINVAL);
    ok("setfsuid", S(138, 33), 0);
    ok("setfsuid", S(138, 0xffff), 33);
    ok("setfsgid", S(139, 34), 20);
    ok("setfsgid", S(139, -1), 34);
    ok("setresuid", S(164, 0xffff, 0xffff, 8), 0);
    ids("leaves two", 0, 0, 8, 20, 20, 20);
    ok("setreuid", S(70, 50, 51), 0);
    ids("setreuid", 50, 51, 51, 20, 20, 20);
    no("setuid to another", S(23, 99), EPERM);
    ok("setuid", S(23, 50), 0);
    ids("setuid", 50, 50, 51, 20, 20, 20);
}
static void test_setuid(void) {
    no("setuid 0xffff", S(23, 0xffff), EINVAL);
    ok("setuid 0x10005", S(23, 0x10005), 0);
    ids("is 5", 5, 5, 5, 0, 0, 0);
    no("and back", S(23, 0), EPERM);
}

static void test_fadvise(void) {
    int p[2];
    test_check(pipe(p) == 0, "pipe");
    for (int advice = 0; advice < 6; advice++)
        ok("fadvise64", S(250, f, 0, 0, 10, advice), 0);
    no("an unknown advice", S(250, f, 0, 0, 10, 6), EINVAL);
    no("a pipe", S(250, p[0], 0, 0, 0, 0), ESPIPE);
    no("a bad descriptor", S(250, 99, 0, 0, 0, 0), EBADF);
    ok("fadvise64_64", S(272, f, 0, 0, 10, 0, 3), 0);
    no("a length of -1", S(272, f, 0, 0, -1, -1, 3), EINVAL);
    no("an unknown advice", S(272, f, 0, 0, 10, 0, 9), EINVAL);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (geteuid() != 0) {
        printf("i386_old_calls: SKIP (needs root)\n");
        return 0;
    }
    char top[] = "/tmp/i386oldXXXXXX";
    if (mkdtemp(top) == NULL || chdir(top) != 0) {
        perror(top);
        return 2;
    }
    umask(022);
    f = open("f", O_CREAT | O_RDWR, 0644);
    test_check(write(f, "hello", 5) == 5 && symlink("f", "l") == 0, "set up");

    test_stat();
    test_names();
    test_ustat();
    in_child("nice", test_nice);
    in_child("signal", test_signal);
    in_child("masks", test_masks);
    test_select();
    test_readdir();
    in_child("chown", test_chown);
    in_child("groups", test_groups);
    in_child("get ids", test_get);
    in_child("set ids", test_set);
    in_child("setuid", test_setuid);
    test_fadvise();
    no("umount of no mount", S(22, top), EINVAL);
    no("umount of nothing", S(22, "nope"), ENOENT);
    no("umount of nowhere", S(22, 1), EFAULT);

    unlink("d/one"), unlink("d/twotwo"), rmdir("d"), unlink("f"), unlink("l");
    test_check(chdir("/") == 0, "chdir");
    rmdir(top);
    return finish_suite("i386_old_calls");
}
