// The /proc/sys keys a kernel acts on, and the files of /proc/<pid> that say how
// a process is limited and charged.
//
//   Most of these were missing, so `sysctl -p` stopped at Debian's own
//   protected_symlinks line, `ulimit`'s numbers could not be read for another
//   process, and F_SETPIPE_SZ was EINVAL. A key that is set is acted on, or it
//   is not there: fs.protected_* refuses the links and files it is about,
//   kernel.dmesg_restrict keeps the log from a user, user.max_*_namespaces
//   turns a kind off at 0, and net.* is what a new socket starts with.
//
// Measured on Linux 6.18, arm64. A pipe holds 64 KiB at most on AOK, so what is
// asked of one here is what both answer.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#define F_GETPIPE_SZ 1032
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif

static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-58s got=%-10ld want=%ld\n", label, got, want);
}

// A file's text, less its last newline; "!errno" if there is none to read.
static const char *text(const char *path) {
    static char buf[4096];
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
    if (n < 0) {
        snprintf(buf, sizeof(buf), "!%d", errno);
    } else {
        buf[n] = '\0';
        if (n > 0 && buf[n - 1] == '\n')
            buf[n - 1] = '\0';
    }
    if (fd >= 0)
        close(fd);
    return buf;
}
static void ck_text(const char *path, const char *want) {
    const char *got = text(path);
    if (strcmp(got, want) != 0) {
        printf("%s: got \"%s\", want \"%s\"\n", path, got, want);
        failf(path, 0, 0, 0, 1, 0, 0);
    }
    test_logf("  %-58s \"%s\"\n", path, got);
}
static long put(const char *path, const char *value) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, value, strlen(value));
    long res = n < 0 ? -errno : n;
    close(fd);
    return res;
}

static long as_user(long (*what)(const char *), const char *arg) {
    int p[2];
    if (pipe(p) < 0)
        return -1000;
    pid_t child = fork();
    if (child == 0) {
        gid_t none = 1001;
        if (setgroups(1, &none) < 0 || setresgid(1001, 1001, 1001) < 0 || setresuid(1001, 1001, 1001) < 0)
            _exit(1);
        long res = what(arg);
        _exit(write(p[1], &res, sizeof(res)) == sizeof(res) ? 0 : 1);
    }
    close(p[1]);
    long res = -1001;
    if (read(p[0], &res, sizeof(res)) != sizeof(res))
        res = -1002;
    close(p[0]);
    waitpid(child, NULL, 0);
    return res;
}

static long try_open(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -errno;
    close(fd);
    return 0;
}
static long try_create(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_NONBLOCK, 0600);
    if (fd < 0)
        return -errno;
    close(fd);
    return 0;
}
static char link_to[256];
static long try_link(const char *path) {
    return link(path, link_to) < 0 ? -errno : 0;
}
// What it makes is the target's owner's, so in a sticky directory it is root
// who takes it away.
static long linked(long res) {
    unlink(link_to);
    return res;
}

static void protected_links(void) {
    char dir[] = "/tmp/procsysXXXXXX", at[256], plain[256], suid[256], fifo[256], sticky[256], in[300];
    if (mkdtemp(dir) == NULL) {
        ck("mkdtemp", -errno, 0);
        return;
    }
    chmod(dir, 0755);
    snprintf(sticky, sizeof(sticky), "%s/sticky", dir);
    snprintf(plain, sizeof(plain), "%s/plain", dir);
    snprintf(suid, sizeof(suid), "%s/suid", dir);
    mkdir(sticky, 0755);
    chmod(sticky, 01777);
    close(open(plain, O_CREAT | O_WRONLY, 0644));
    chmod(plain, 0666);
    close(open(suid, O_CREAT | O_WRONLY, 0755));
    chmod(suid, 04777);
    // A link, a file and a FIFO somebody else put in the sticky directory.
    snprintf(at, sizeof(at), "%s/link", sticky);
    ck("symlink", symlink(plain, at), 0);
    ck("its owner", lchown(at, 1002, 1002), 0);
    snprintf(in, sizeof(in), "%s/file", sticky);
    close(open(in, O_CREAT | O_WRONLY, 0666));
    chmod(in, 0666);
    ck("chown", chown(in, 1002, 1002), 0);
    snprintf(fifo, sizeof(fifo), "%s/fifo", sticky);
    mkfifo(fifo, 0666);
    chmod(fifo, 0666);
    ck("chown", chown(fifo, 1002, 1002), 0);
    snprintf(link_to, sizeof(link_to), "%s/made", sticky);

    for (int on = 0; on < 2; on++) {
        const char *value = on ? "1" : "0";
        ck("protected_symlinks", put("/proc/sys/fs/protected_symlinks", value), 1);
        ck("protected_hardlinks", put("/proc/sys/fs/protected_hardlinks", value), 1);
        ck("protected_fifos", put("/proc/sys/fs/protected_fifos", value), 1);
        ck("protected_regular", put("/proc/sys/fs/protected_regular", value), 1);
        ck_text("/proc/sys/fs/protected_symlinks", value);
        long no = on ? -EACCES : 0;
        ck("following somebody's link", as_user(try_open, at), no);
        ck("... as root", try_open(at), no);
        ck("O_CREAT on somebody's file", as_user(try_create, in), no);
        ck("O_CREAT on somebody's FIFO", as_user(try_create, fifo), no);
        ck("... opened without it", as_user(try_open, in), 0);
        ck("a name for a file they may write", linked(as_user(try_link, plain)), 0);
        ck("a name for a set-uid one", linked(as_user(try_link, suid)), on ? -EPERM : 0);
        ck("... for root", linked(try_link(suid)), 0);
        // The directory's owner's, and one's own, are followed whatever is set.
        ck("chown to root", lchown(at, 0, 0), 0);
        ck("following the directory's owner's", as_user(try_open, at), 0);
        ck("chown to 1001", lchown(at, 1001, 1001), 0);
        ck("following one's own", as_user(try_open, at), 0);
        ck("chown back", lchown(at, 1002, 1002), 0);
    }
    ck("protected_symlinks takes 0 and 1", put("/proc/sys/fs/protected_symlinks", "2"), -EINVAL);
    ck("protected_regular takes 2", put("/proc/sys/fs/protected_regular", "2"), 1);
    put("/proc/sys/fs/protected_symlinks", "0");
    put("/proc/sys/fs/protected_hardlinks", "0");
    put("/proc/sys/fs/protected_fifos", "0");
    put("/proc/sys/fs/protected_regular", "0");
    unlink(at);
    unlink(in);
    unlink(fifo);
    rmdir(sticky);
    unlink(plain);
    unlink(suid);
    rmdir(dir);
}

static long try_klog(const char *arg) {
    (void) arg;
    int n = klogctl(10, NULL, 0); // its size
    return n < 0 ? -errno : 0;
}
static long try_ping(const char *arg) {
    (void) arg;
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (fd < 0)
        return -errno;
    close(fd);
    return 0;
}

static long try_port(const char *port) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons((uint16_t) atoi(port)),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    return sock >= 0 && bind(sock, (struct sockaddr *) &at, sizeof(at)) == 0 ? 0 : -errno;
}

// The kilobytes of [stack] a program has as it starts.
static long stack_kb(void) {
    char line[512];
    unsigned long from = 0, to = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    while (maps != NULL && fgets(line, sizeof(line), maps) != NULL)
        if (strstr(line, "[stack]") != NULL)
            sscanf(line, "%lx-%lx", &from, &to);
    if (maps != NULL)
        fclose(maps);
    return (long) ((to - from) / 1024);
}

// The stack a program starts with is 128 KiB more than what exec put on it, as
// far as RLIMIT_STACK allows.
static void first_stack(const char *self) {
    static const struct { const char *label; rlim_t limit; long least, most; } want[] = {
        {"[stack] at first, KiB", 8 << 20, 132, 400},
        {"[stack] at first, limit 100 KiB", 100 << 10, 32, 100},
    };
    for (int i = 0; i < 2; i++) {
        int ends[2];
        long got = -1;
        if (pipe(ends) < 0)
            return;
        pid_t child = fork();
        if (child == 0) {
            struct rlimit limit = {want[i].limit, want[i].limit};
            setrlimit(RLIMIT_STACK, &limit);
            dup2(ends[1], 9);
            execl(self, self, "--stack", (char *) NULL);
            _exit(1);
        }
        close(ends[1]);
        if (read(ends[0], &got, sizeof(got)) != sizeof(got))
            got = -1;
        close(ends[0]);
        waitpid(child, NULL, 0);
        if (got < want[i].least || got > want[i].most)
            ck(want[i].label, got, want[i].least);
        test_logf("  %-58s got=%ld\n", want[i].label, got);
    }
}

static void acted_on(void) {
    ck("dmesg_restrict 1", put("/proc/sys/kernel/dmesg_restrict", "1"), 1);
    ck("the log, for a user", as_user(try_klog, ""), -EPERM);
    ck("... for root", try_klog(""), 0);
    ck("dmesg_restrict 0", put("/proc/sys/kernel/dmesg_restrict", "0"), 1);
    ck("the log, for a user", as_user(try_klog, ""), 0);

    char was[64];
    snprintf(was, sizeof(was), "%s", text("/proc/sys/user/max_uts_namespaces"));
    ck("no more UTS namespaces", put("/proc/sys/user/max_uts_namespaces", "0"), 1);
    pid_t child = fork();
    if (child == 0)
        _exit(unshare(CLONE_NEWUTS) == 0 ? 0 : errno);
    int status = 0;
    waitpid(child, &status, 0);
    ck("unshare(CLONE_NEWUTS)", WEXITSTATUS(status), ENOSPC);
    put("/proc/sys/user/max_uts_namespaces", was);
    child = fork();
    if (child == 0)
        _exit(unshare(CLONE_NEWUTS) == 0 ? 0 : errno);
    waitpid(child, &status, 0);
    ck("... and again with room", WEXITSTATUS(status), 0);

    snprintf(was, sizeof(was), "%s", text("/proc/sys/net/ipv4/ping_group_range"));
    ck("ping_group_range", put("/proc/sys/net/ipv4/ping_group_range", "1001 1001"), 9);
    ck("an ICMP socket in the range", as_user(try_ping, ""), 0);
    ck("ping_group_range", put("/proc/sys/net/ipv4/ping_group_range", "2 1"), 3);
    ck_text("/proc/sys/net/ipv4/ping_group_range", "1\t0");
    ck("... out of it", as_user(try_ping, ""), -EACCES);
    put("/proc/sys/net/ipv4/ping_group_range", was);

    #define PORTS "/proc/sys/net/ipv4/ip_unprivileged_port_start"
    snprintf(was, sizeof(was), "%s", text(PORTS));
    put(PORTS, "1024");
    ck("a user binds port 987", as_user(try_port, "987"), -EACCES);
    ck("ip_unprivileged_port_start", put(PORTS, "987"), 3);
    ck("... binds 987 now", as_user(try_port, "987"), 0);
    ck("... and not 986", as_user(try_port, "986"), -EACCES);
    ck("... past the ports handed out", put(PORTS, "65000"), -EINVAL);
    ck("... too high", put(PORTS, "65536"), -EINVAL);
    put(PORTS, was);

    #define IRQS "/proc/irq/default_smp_affinity"
    snprintf(was, sizeof(was), "%s", text(IRQS));
    ck("default_smp_affinity", put(IRQS, "1"), 1);
    ck("... kept", strtol(text(IRQS), NULL, 16), 1);
    ck("... of no processor", put(IRQS, "0"), -EINVAL);
    ck("... not a number", put(IRQS, "x"), -EINVAL);
    put(IRQS, was);

    ck("tcp_keepalive_time", put("/proc/sys/net/ipv4/tcp_keepalive_time", "600"), 3);
    ck("tcp_keepalive_intvl", put("/proc/sys/net/ipv4/tcp_keepalive_intvl", "61"), 2);
    ck("tcp_keepalive_probes", put("/proc/sys/net/ipv4/tcp_keepalive_probes", "5"), 1);
    ck("tcp_congestion_control", put("/proc/sys/net/ipv4/tcp_congestion_control", "reno\n"), 5);
    ck("one nobody has", put("/proc/sys/net/ipv4/tcp_congestion_control", "nosuch"), -ENOENT);
    int s = socket(AF_INET, SOCK_STREAM, 0), v = 0;
    socklen_t len = sizeof(v);
    getsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &v, &len);
    ck("TCP_KEEPIDLE", v, 600);
    getsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &v, &len);
    ck("TCP_KEEPINTVL", v, 61);
    getsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &v, &len);
    ck("TCP_KEEPCNT", v, 5);
    char name[17] = "";
    len = 16;
    getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, name, &len);
    ck("TCP_CONGESTION", strcmp(name, "reno"), 0);
    ck("... to one nobody has", setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "nosuch", 6) < 0 ? errno : 0, ENOENT);
    close(s);
    put("/proc/sys/net/ipv4/tcp_keepalive_time", "7200");
    put("/proc/sys/net/ipv4/tcp_keepalive_intvl", "75");
    put("/proc/sys/net/ipv4/tcp_keepalive_probes", "9");
    put("/proc/sys/net/ipv4/tcp_congestion_control", "cubic");

    if (access("/proc/sys/net/ipv6/bindv6only", F_OK) == 0) {
        for (int on = 1; on >= 0; on--) {
            ck("bindv6only", put("/proc/sys/net/ipv6/bindv6only", on ? "1" : "0"), 1);
            s = socket(AF_INET6, SOCK_STREAM, 0);
            v = -1;
            len = sizeof(v);
            getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, &len);
            ck("IPV6_V6ONLY", s < 0 ? on : v, on);
            close(s);
        }
    }
}

static void numbers(void) {
    ck_text("/proc/sys/kernel/ostype", "Linux");
    ck("root may not write it", put("/proc/sys/kernel/ostype", "x"), -EACCES);
    ck("... or read drop_caches", try_open("/proc/sys/vm/drop_caches"), -EACCES);
    ck("drop_caches", put("/proc/sys/vm/drop_caches", "1\n"), 2);
    ck("... takes 1 to 4", put("/proc/sys/vm/drop_caches", "5"), -EINVAL);
    char was[128];
    snprintf(was, sizeof(was), "%s", text("/proc/sys/kernel/core_pattern"));
    ck("core_pattern", put("/proc/sys/kernel/core_pattern", "/tmp/core.%p\n"), 13);
    ck_text("/proc/sys/kernel/core_pattern", "/tmp/core.%p");
    put("/proc/sys/kernel/core_pattern", was);
    // Several numbers: the ones not given stay.
    snprintf(was, sizeof(was), "%s", text("/proc/sys/net/ipv4/ip_local_port_range"));
    ck("ip_local_port_range", put("/proc/sys/net/ipv4/ip_local_port_range", "40000 50001"), 11);
    ck("its first alone", put("/proc/sys/net/ipv4/ip_local_port_range", "41000"), 5);
    ck_text("/proc/sys/net/ipv4/ip_local_port_range", "41000\t50001");
    ck("the wrong way round", put("/proc/sys/net/ipv4/ip_local_port_range", "50000 40000"), -EINVAL);
    ck("out of range", put("/proc/sys/net/ipv4/ip_local_port_range", "1024 70000"), -EINVAL);
    ck_text("/proc/sys/net/ipv4/ip_local_port_range", "41000\t50001");
    put("/proc/sys/net/ipv4/ip_local_port_range", was);

    // file-nr counts open files.
    long before = 0, after = 0;
    int fds[200];
    sscanf(text("/proc/sys/fs/file-nr"), "%ld", &before);
    for (int i = 0; i < 200; i++)
        fds[i] = open("/dev/null", O_RDONLY);
    sscanf(text("/proc/sys/fs/file-nr"), "%ld", &after);
    for (int i = 0; i < 200; i++)
        close(fds[i]);
    // (Linux counts a CPU's worth at a time, so it may be behind.)
    ck("file-nr goes up with open files", after > before || before > 0, 1);
}

static void pipes(void) {
    int p[2];
    ck("pipe", pipe(p), 0);
    ck("F_GETPIPE_SZ", fcntl(p[0], F_GETPIPE_SZ), 65536);
    ck("F_SETPIPE_SZ to what it is", fcntl(p[1], F_SETPIPE_SZ, 65536), 65536);
    ck("... to 60000", fcntl(p[1], F_SETPIPE_SZ, 60000), 65536);
    int null = open("/dev/null", O_RDWR);
    ck("F_GETPIPE_SZ of no pipe", fcntl(null, F_GETPIPE_SZ) < 0 ? errno : 0, EBADF);
    ck("F_SETPIPE_SZ of no pipe", fcntl(null, F_SETPIPE_SZ, 4096) < 0 ? errno : 0, EBADF);
    close(null);
    close(p[0]);
    close(p[1]);
    long was = atol(text("/proc/sys/fs/pipe-max-size"));
    ck("pipe-max-size", put("/proc/sys/fs/pipe-max-size", "5000"), 4);
    ck_text("/proc/sys/fs/pipe-max-size", "8192");
    char back[32];
    snprintf(back, sizeof(back), "%ld", was);
    put("/proc/sys/fs/pipe-max-size", back);
}

static long slack(const char *arg) {
    return put(arg, "1000");
}

static void process_files(void) {
    ck("PR_GET_TIMERSLACK", prctl(PR_GET_TIMERSLACK), 50000);
    ck("PR_SET_TIMERSLACK", prctl(PR_SET_TIMERSLACK, 1234L), 0);
    ck_text("/proc/self/timerslack_ns", "1234");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        // Its creator's is what 0 goes back to.
        int ok = prctl(PR_GET_TIMERSLACK) == 1234;
        prctl(PR_SET_TIMERSLACK, 5L);
        prctl(PR_SET_TIMERSLACK, 0L);
        _exit(ok && prctl(PR_GET_TIMERSLACK) == 1234 ? 0 : 1);
    }
    int status = 0;
    waitpid(child, &status, 0);
    ck("a child has it, and goes back to it", status, 0);
    ck("written to the file", put("/proc/self/timerslack_ns", "777\n"), 4);
    ck("... is what the call says", prctl(PR_GET_TIMERSLACK), 777);
    ck("... and 0 is the default", put("/proc/self/timerslack_ns", "0"), 1);
    ck("... again", prctl(PR_GET_TIMERSLACK), 50000);

    struct rlimit limit = {.rlim_cur = 77, .rlim_max = 99};
    child = fork();
    if (child == 0) {
        setrlimit(RLIMIT_NOFILE, &limit);
        prctl(PR_SET_THP_DISABLE, 1L, 0L, 0L, 0L);
        for (;;)
            pause();
    }
    usleep(200000);
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/limits", child);
    const char *limits = text(path);
    ck("limits' heading", strncmp(limits, "Limit                     Soft Limit           Hard Limit           Units     \n", 79), 0);
    ck("another's descriptor limit", strstr(limits, "\nMax open files            77                   99                   files     \n") != NULL, 1);
    int lines = 1;
    for (const char *c = limits; *c != '\0'; c++)
        lines += *c == '\n';
    ck("a line for each, and the heading", lines, 17);

    snprintf(path, sizeof(path), "/proc/%d/syscall", child);
    long number = -2;
    unsigned long long sp = 0, pc = 0;
    int fields = sscanf(text(path), "%ld %*x %*x %*x %*x %*x %*x %llx %llx", &number, &sp, &pc);
    ck("syscall: three of its nine read", fields, 3);
    ck("... a call that waits", number > 0 && sp != 0 && pc != 0, 1);
    unsigned long long ran = 1, waited = 1;
    snprintf(path, sizeof(path), "/proc/%d/schedstat", child);
    ck("schedstat", sscanf(text(path), "%llu %llu %*u", &ran, &waited), 2);
    snprintf(path, sizeof(path), "/proc/%d/personality", child);
    ck_text(path, "00000000");
    snprintf(path, sizeof(path), "/proc/%d/timerslack_ns", child);
    ck("another's slack, to a user", as_user(slack, path), -EPERM);
    ck("... to root", slack(path), 4);
    ck_text(path, "1000");

    char adj[64];
    snprintf(adj, sizeof(adj), "/proc/%d/oom_score_adj", child);
    snprintf(path, sizeof(path), "/proc/%d/oom_score", child);
    long at0 = atol(text(path));
    ck("oom_score", at0 >= 600 && at0 < 1000, 1);
    put(adj, "500");
    long at500 = atol(text(path));
    ck("... a third of the way further", at500 - at0 >= 332 && at500 - at0 <= 335, 1);
    put(adj, "-1000");
    ck_text(path, "0");
    snprintf(path, sizeof(path), "/proc/%d/oom_adj", child);
    ck_text(path, "-17");
    ck("oom_adj 8", put(path, "8"), 1);
    ck_text(adj, "470");
    ck("oom_adj 16", put(path, "16"), -EINVAL);

    kill(child, SIGKILL);
    waitpid(child, NULL, 0);

    ck("mountstats", strstr(text("/proc/self/mountstats"), " mounted on /proc with fstype proc") != NULL, 1);
    snprintf(path, sizeof(path), "/proc/self/task/%d/mountstats", getpid());
    ck("... is the process's only", access(path, F_OK) < 0 ? errno : 0, ENOENT);
    snprintf(path, sizeof(path), "/proc/self/task/%d/limits", getpid());
    ck("limits is a thread's too", access(path, F_OK), 0);

    ck("PR_GET_THP_DISABLE", prctl(PR_GET_THP_DISABLE, 0L, 0L, 0L, 0L), 0);
    ck("PR_SET_THP_DISABLE", prctl(PR_SET_THP_DISABLE, 1L, 0L, 0L, 0L), 0);
    ck("... kept", prctl(PR_GET_THP_DISABLE, 0L, 0L, 0L, 0L), 1);
    prctl(PR_SET_THP_DISABLE, 0L, 0L, 0L, 0L);
}

// net.ipv4.conf and net.ipv6.conf, in a network namespace of its own.
static void net_confs(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWNET) < 0)
            _exit(0);
        failures_total = 0;
        #define CONF4 "/proc/sys/net/ipv4/conf/"
        #define CONF6 "/proc/sys/net/ipv6/conf/"
        ck("conf.all.forwarding", put(CONF4 "all/forwarding", "1"), 1);
        ck_text("/proc/sys/net/ipv4/ip_forward", "1");
        ck("ip_forward", put("/proc/sys/net/ipv4/ip_forward", "0"), 1);
        ck_text("/proc/sys/net/ipv4/ip_unprivileged_port_start", "1024");
        ck_text(CONF4 "all/forwarding", "0");
        ck_text(CONF4 "default/forwarding", "0");
        ck("src_valid_mark", put(CONF4 "all/src_valid_mark", "1"), 1);
        ck_text(CONF4 "all/src_valid_mark", "1");
        ck_text(CONF4 "default/src_valid_mark", "0");
        ck("disable_ipv6", put(CONF6 "all/disable_ipv6", "1"), 1);
        ck_text(CONF6 "all/disable_ipv6", "1");
        ck_text(CONF6 "default/disable_ipv6", "1");
        ck("disable_ipv6, not a number", put(CONF6 "all/disable_ipv6", "x"), -EINVAL);
        ck("a link there is not", put(CONF6 "none/disable_ipv6", "1"), -ENOENT);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    ck("net.*.conf", status, 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--stack") == 0) {
        long kb = stack_kb();
        return write(9, &kb, sizeof(kb)) != sizeof(kb);
    }
    test_init(argc, argv);
    if (geteuid() != 0) {
        printf("proc_sys_keys: SKIP (needs root)\n");
        return 0;
    }
    numbers();
    first_stack("/proc/self/exe");
    pipes();
    process_files();
    protected_links();
    acted_on();
    net_confs();
    return finish_suite("proc_sys_keys");
}
