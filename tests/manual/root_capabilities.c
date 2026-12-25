// Root is what its capabilities are. A capability root drops -- from its
// effective set with capset, or for good with the bounding set and an exec --
// is refused it, call by call, and one it kept still works.
//
// AOK kept the sets and showed them, but every check took uid 0 for all of
// them: `setpriv --bounding-set=-all mount ...` mounted, and a systemd service
// with CapabilityBoundingSet= was confined by nothing. Each case below is run
// twice in a child of its own, once with everything and once without the
// capabilities the call needs, and passes on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

// i386's plain numbers are the 16-bit calls, which nothing uses any more.
#ifdef SYS_setresuid32
#undef SYS_setresuid
#define SYS_setresuid SYS_setresuid32
#undef SYS_setgroups
#define SYS_setgroups SYS_setgroups32
#undef SYS_setfsuid
#define SYS_setfsuid SYS_setfsuid32
#endif

enum {
    CHOWN = 0, DAC_OVERRIDE = 1, DAC_READ_SEARCH = 2, FOWNER = 3, KILL = 5, SETGID = 6, SETUID = 7,
    NET_BIND_SERVICE = 10, NET_ADMIN = 12, NET_RAW = 13, IPC_OWNER = 15, SYS_CHROOT = 18, SYS_ADMIN = 21,
    SYS_BOOT = 22, SYS_NICE = 23, SYS_RESOURCE = 24, MKNOD = 27, SYSLOG = 34,
};
#define C(cap) (1ull << (cap))

struct header { unsigned version; int pid; };
struct data { unsigned effective, permitted, inheritable; };

static int caps_get(struct data d[2]) {
    struct header h = {.version = 0x20080522};
    return (int) syscall(SYS_capget, &h, d);
}
static int caps_set(struct data d[2]) {
    struct header h = {.version = 0x20080522};
    return (int) syscall(SYS_capset, &h, d);
}
static int caps_drop(unsigned long long drop) {
    struct data d[2];
    if (caps_get(d) != 0)
        return -1;
    for (int i = 0; i < 2; i++) {
        unsigned keep = ~(unsigned) (drop >> (32 * i));
        d[i].effective &= keep;
        d[i].permitted &= keep;
        d[i].inheritable &= keep;
    }
    return caps_set(d);
}

static char dir[] = "/tmp/rootcapsXXXXXX";
static pid_t other; // a process of uid 1000
static int shmid;

// Each returns 0, or the errno it was refused with.
#define TRY(e) ((e) < 0 ? errno : 0)
static int do_mount(void) { return TRY(mount("none", "mnt", "tmpfs", 0, NULL)); }
static int do_chown(void) { return TRY(chown("mine", 1000, 1000)); }
static int do_chmod(void) { return TRY(chmod("theirs", 0600)); }
static int do_write(void) { return TRY(open("theirs", O_WRONLY)); }
static int do_read(void) { return TRY(open("theirs", O_RDONLY)); }
static int do_list(void) { return TRY(open("theirdir", O_RDONLY | O_DIRECTORY)); }
static int do_search(void) { return TRY(access("theirdir/in", F_OK)); }
static int do_create(void) { return TRY(open("theirdir/new", O_CREAT | O_WRONLY, 0600)); }
static int do_access(void) { return TRY(access("theirs", W_OK)); }
static int do_mknod(void) { return TRY(mknod("null", S_IFCHR | 0666, makedev(1, 3))); }
static int do_mkfifo(void) { return TRY(mknod("fifo", S_IFIFO | 0666, 0)); }
static int do_chroot(void) { return TRY(chroot("/")); }
static int do_setuid(void) { return TRY(syscall(SYS_setresuid, 1000, 1000, 1000)); }
static int do_setgroups(void) { gid_t g = 7; return TRY(syscall(SYS_setgroups, 1, &g)); }
static int do_kill(void) { return TRY(kill(other, 0)); }
static int do_unlink(void) { return TRY(unlink("sticky/theirs")); }
static int do_nice(void) { return TRY(setpriority(PRIO_PROCESS, 0, -5)); }
static int do_shm(void) { return shmat(shmid, NULL, 0) == (void *) -1 ? errno : 0; }
static int do_hostname(void) {
    char name[256];
    return gethostname(name, sizeof(name)) < 0 ? -1 : TRY(sethostname(name, strlen(name)));
}
static int do_proc_sys(void) {
    char name[256];
    int fd = open("/proc/sys/kernel/hostname", O_RDWR);
    ssize_t n = fd < 0 ? -1 : read(fd, name, sizeof(name));
    return n < 0 ? errno : TRY(pwrite(fd, name, (size_t) n, 0));
}
static int do_utimes(void) {
    struct timespec t[2] = {{1, 0}, {1, 0}};
    return TRY(utimensat(AT_FDCWD, "theirs", t, 0));
}
static int do_touch(void) { return TRY(utimensat(AT_FDCWD, "theirs", NULL, 0)); }
static int do_bind(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(977)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return TRY(bind(socket(AF_INET, SOCK_STREAM, 0), (void *) &a, sizeof(a)));
}
static int do_raw(void) { return TRY(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)); }
static int do_mark(void) {
    int v = 1;
    return TRY(setsockopt(socket(AF_INET, SOCK_DGRAM, 0), SOL_SOCKET, SO_MARK, &v, sizeof(v)));
}
static int do_rcvbufforce(void) {
    int v = 65536;
    return TRY(setsockopt(socket(AF_INET, SOCK_DGRAM, 0), SOL_SOCKET, SO_RCVBUFFORCE, &v, sizeof(v)));
}
static int do_rlimit(void) {
    struct rlimit l = {64, 64};
    if (setrlimit(RLIMIT_NOFILE, &l) != 0)
        return -1;
    l.rlim_max = 65;
    return TRY(setrlimit(RLIMIT_NOFILE, &l));
}
// With no magic numbers it does nothing; the privilege is asked first.
static int do_reboot(void) { return TRY(syscall(SYS_reboot, 0, 0, 0, 0)); }
// How much of the log is unread; and reading it all, which needs nothing.
static int do_syslog(void) { return TRY(syscall(SYS_syslog, 9, NULL, 0)); }
static int do_syslog_all(void) { char b[16]; return TRY(syscall(SYS_syslog, 3, b, sizeof(b))); }
static int do_regain(void) {
    struct data d[2];
    caps_get(d);
    d[0].effective |= C(SYS_ADMIN);
    d[0].permitted |= C(SYS_ADMIN);
    return TRY(caps_set(d));
}

static const struct {
    const char *name;
    int (*call)(void);
    unsigned long long drop;
    int with, without; // the errno with every capability, and without `drop`
} cases[] = {
    {"mount", do_mount, C(SYS_ADMIN), 0, EPERM},
    {"chown", do_chown, C(CHOWN), 0, EPERM},
    {"chmod of another's file", do_chmod, C(FOWNER), 0, EPERM},
    {"write another's 0600 file", do_write, C(DAC_OVERRIDE), 0, EACCES},
    {"read it", do_read, C(DAC_OVERRIDE) | C(DAC_READ_SEARCH), 0, EACCES},
    {"read it with DAC_READ_SEARCH", do_read, C(DAC_OVERRIDE), 0, 0},
    {"read it with DAC_OVERRIDE", do_read, C(DAC_READ_SEARCH), 0, 0},
    {"list another's 0700 directory", do_list, C(DAC_OVERRIDE) | C(DAC_READ_SEARCH), 0, EACCES},
    {"list it with DAC_READ_SEARCH", do_list, C(DAC_OVERRIDE), 0, 0},
    {"search it", do_search, C(DAC_OVERRIDE) | C(DAC_READ_SEARCH), 0, EACCES},
    {"search it with DAC_READ_SEARCH", do_search, C(DAC_OVERRIDE), 0, 0},
    {"create in it with DAC_READ_SEARCH", do_create, C(DAC_OVERRIDE), 0, EACCES},
    {"access(W_OK)", do_access, C(DAC_OVERRIDE), 0, EACCES},
    {"mknod of a device", do_mknod, C(MKNOD), 0, EPERM},
    {"mknod of a FIFO", do_mkfifo, C(MKNOD), 0, 0},
    {"chroot", do_chroot, C(SYS_CHROOT), 0, EPERM},
    {"setresuid", do_setuid, C(SETUID), 0, EPERM},
    {"setgroups", do_setgroups, C(SETGID), 0, EPERM},
    {"kill of another's process", do_kill, C(KILL), 0, EPERM},
    {"unlink of another's file in a sticky directory", do_unlink, C(FOWNER), 0, EPERM},
    {"setpriority(-5)", do_nice, C(SYS_NICE), 0, EACCES},
    {"shmat of another's 0600 segment", do_shm, C(IPC_OWNER), 0, EACCES},
    {"shmat without SYS_ADMIN", do_shm, C(SYS_ADMIN), 0, 0},
    {"sethostname", do_hostname, C(SYS_ADMIN), 0, EPERM},
    {"write of /proc/sys, which goes by uid", do_proc_sys, ~0ull, 0, 0},
    {"utimensat with a time", do_utimes, C(FOWNER), 0, EPERM},
    {"utimensat with now, by DAC_OVERRIDE", do_touch, C(FOWNER), 0, 0},
    {"utimensat with now", do_touch, C(FOWNER) | C(DAC_OVERRIDE), 0, EACCES},
    {"bind to port 977", do_bind, C(NET_BIND_SERVICE), 0, EACCES},
    {"a raw socket", do_raw, C(NET_RAW), 0, EPERM},
    {"SO_MARK", do_mark, C(NET_ADMIN) | C(NET_RAW), 0, EPERM},
    {"SO_RCVBUFFORCE", do_rcvbufforce, C(NET_ADMIN), 0, EPERM},
    {"raising a hard limit", do_rlimit, C(SYS_RESOURCE), 0, EPERM},
    {"reboot", do_reboot, C(SYS_BOOT), EINVAL, EPERM},
    {"syslog", do_syslog, C(SYSLOG) | C(SYS_ADMIN), 0, EPERM},
    {"syslog, the whole log", do_syslog_all, C(SYSLOG) | C(SYS_ADMIN), 0, 0},
    {"capset, to have a dropped one back", do_regain, C(SYS_ADMIN), 0, EPERM},
};

static int child(int (*fn)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int got = fn();
        _exit(got < 0 || got > 254 ? 255 : got);
    }
    int st;
    if (pid < 0 || waitpid(pid, &st, 0) != pid)
        return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}

static unsigned which;
static int run_with(void) { return cases[which].call(); }
static int run_without(void) { return caps_drop(cases[which].drop) != 0 ? 255 : cases[which].call(); }

// What an exec leaves of root: the bounding set, which is all it takes from
// being uid 0.
static const char *self;
static int run_bounded_exec(void) {
    if (prctl(PR_CAPBSET_DROP, SYS_ADMIN, 0, 0, 0) != 0)
        return 255;
    execl(self, self, "--mount", (char *) NULL);
    return 254;
}

// setfsuid takes the file capabilities with it, and brings them back.
static int run_setfsuid(void) {
    if (open("theirs", O_WRONLY) < 0)
        return 1;
    syscall(SYS_setfsuid, 1001);
    struct data d[2];
    if (caps_get(d) != 0 || (d[0].effective & C(DAC_OVERRIDE)) || !(d[0].effective & C(SYS_ADMIN)) ||
            !(d[0].permitted & C(DAC_OVERRIDE)))
        return 2;
    if (open("theirs", O_WRONLY) >= 0 || errno != EACCES)
        return 3;
    syscall(SYS_setfsuid, 0);
    return open("theirs", O_WRONLY) < 0 ? 4 : 0;
}

// access asks as the real uid, open as the effective one.
static int run_access_real(void) {
    if (syscall(SYS_setresuid, 1001, 0, 0) != 0)
        return 1;
    if (access("theirs", R_OK) == 0 || errno != EACCES)
        return 2;
    if (faccessat(AT_FDCWD, "theirs", R_OK, AT_EACCESS) != 0)
        return 3;
    return open("theirs", O_RDWR) < 0 ? 4 : 0;
}

// And the other way about: a capability without uid 0 is a capability.
static int run_user_with_cap(void) {
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || syscall(SYS_setresuid, 1001, 1001, 1001) != 0)
        return 1;
    if (open("theirs", O_WRONLY) >= 0)
        return 2;
    struct data d[2] = {{.effective = C(DAC_OVERRIDE), .permitted = C(DAC_OVERRIDE)}};
    if (caps_set(d) != 0)
        return 3;
    if (open("theirs", O_WRONLY) < 0)
        return 4;
    return chmod("theirs", 0600) == 0 ? 5 : 0;
}

// Debian's kernels start with kernel.dmesg_restrict on, and then reading the
// whole log takes the capability too. AOK has no such setting.
static int dmesg_restricted(void) {
    FILE *f = fopen("/proc/sys/kernel/dmesg_restrict", "r");
    int v = 0;
    if (f != NULL) {
        if (fscanf(f, "%d", &v) != 1)
            v = 0;
        fclose(f);
    }
    return v;
}

static int put(const char *path, uid_t uid) {
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    return fd < 0 || close(fd) != 0 || chown(path, uid, uid) != 0 || chmod(path, 0600) != 0 ? -1 : 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--mount") == 0)
        _exit(do_mount());
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    struct data d[2];
    if (geteuid() != 0 || caps_get(d) != 0 || (~d[0].effective & 0x7fffffffu) != 0) {
        printf("root_capabilities: SKIP (needs root with every capability)\n");
        return 0;
    }
    self = realpath("/proc/self/exe", NULL);
    // A mount namespace of its own, so that what the mount case mounts goes
    // away with it.
    if (self == NULL || unshare(CLONE_NEWNS) != 0 || mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
            mkdtemp(dir) == NULL || chmod(dir, 0755) != 0 || chdir(dir) != 0) {
        printf("FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    umask(0);
    // A segment uid 1000 made: a creator is an owner too, whoever it is given to.
    key_t key = 0x40000000 | getpid();
    pid_t maker = fork();
    if (maker == 0)
        _exit(syscall(SYS_setresuid, 1000, 1000, 1000) != 0 || shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600) < 0);
    waitpid(maker, NULL, 0);
    shmid = shmget(key, 0, 0);
    if (mkdir("mnt", 0755) != 0 || put("theirs", 1000) != 0 || mkdir("theirdir", 0700) != 0 ||
            put("theirdir/in", 1000) != 0 || chown("theirdir", 1000, 1000) != 0 ||
            mkdir("sticky", 01777) != 0 || chmod("sticky", 01777) != 0 || chown("sticky", 1001, 1001) != 0 ||
            shmid < 0) {
        printf("FAIL setup in %s: %s\n", dir, strerror(errno));
        return 1;
    }
    other = fork();
    if (other == 0) {
        if (syscall(SYS_setresuid, 1000, 1000, 1000) != 0)
            _exit(1);
        for (;;)
            pause();
    }
    // Until it is uid 1000 the kill case says nothing.
    for (int i = 0; i < 2000; i++) {
        char path[64], line[128];
        snprintf(path, sizeof(path), "/proc/%d/status", other);
        FILE *f = fopen(path, "r");
        int uid = 0;
        while (f != NULL && fgets(line, sizeof(line), f) != NULL)
            if (sscanf(line, "Uid: %d", &uid) == 1)
                break;
        if (f != NULL)
            fclose(f);
        if (uid == 1000)
            break;
        usleep(1000);
    }

    for (which = 0; which < sizeof(cases) / sizeof(cases[0]); which++) {
        char label[128];
        for (int without = 0; without < 2; without++) {
            // What a case uses up, made again.
            put("mine", 0);
            put("sticky/theirs", 1000);
            unlink("null");
            unlink("fifo");
            unlink("theirdir/new");
            snprintf(label, sizeof(label), "%s, %s", cases[which].name,
                     without ? "without the capability" : "as root");
            int want = without ? cases[which].without : cases[which].with;
            if (without && cases[which].call == do_syslog_all && dmesg_restricted())
                want = EPERM;
            test_check_eq(label, child(without ? run_without : run_with), want);
            umount("mnt");
        }
    }
    test_check_eq("mount after an exec with SYS_ADMIN out of the bounding set", child(run_bounded_exec), EPERM);
    test_check_eq("setfsuid moves the file capabilities (step)", child(run_setfsuid), 0);
    test_check_eq("access asks as the real uid (step)", child(run_access_real), 0);
    test_check_eq("DAC_OVERRIDE without uid 0 (step)", child(run_user_with_cap), 0);

    kill(other, SIGKILL);
    waitpid(other, NULL, 0);
    shmctl(shmid, IPC_RMID, NULL);
    const char *files[] = {"mine", "theirs", "null", "fifo", "theirdir/new", "theirdir/in", "sticky/theirs"};
    for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); i++)
        unlink(files[i]);
    rmdir("mnt");
    rmdir("theirdir");
    rmdir("sticky");
    if (chdir("/") != 0 || rmdir(dir) != 0)
        printf("note: %s was left behind\n", dir);
    return finish_suite("root_capabilities");
}
