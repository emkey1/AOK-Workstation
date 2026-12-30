// What Docker's daemon and runc ask of the kernel around a container.
//
//   covered   a file held open has another bound over it: the held one's link in
//             /proc/self/fd is its path, not "(deleted)" (`docker cp`); removed,
//             it is
//   default   the first process of a pid namespace is not ended or stopped by a
//             signal it has no handler for, from outside or inside, to it or to its
//             group (`docker stop` of a plain program waits, and then kills it)
//   blocked   but one it blocks is kept, and sigtimedwait takes it (systemd's way),
//             and one that is let in with no handler does nothing
//   handler   and one it handles runs the handler
//   fault     a fault of its own ends it, and so does SIGKILL from outside
//   reconnect a UDP socket of a private network connected to ::1, to nothing and to
//             127.0.0.1 has the address of the last; one bound keeps its own
//             (getaddrinfo aborted iptables, and Docker's names did not work)
//   answer    a datagram from a socket bound to 127.0.0.11 is from there, and a TCP
//             connection from one bound to 127.0.0.12 (Docker's name server is at
//             the first, and musl takes an answer from nowhere else)
//   filter    a socket filter that lets nothing in, on a listener and on a UDP
//             socket: it is there, it goes, a connection made meanwhile arrives and
//             a datagram does not; SO_LOCK_FILTER keeps it (Docker 28's ports)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NAME "docker_daemon_asks"
static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { printf(NAME ": " __VA_ARGS__); printf("\n"); failures++; } } while (0)
#define MUST(cond, ...) do { if (!(cond)) { printf(NAME ": " __VA_ARGS__); printf(" (errno %d: %s)\n", errno, strerror(errno)); fflush(stdout); exit(1); } } while (0)

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0) {
        if (write(fd, text, strlen(text)) < 0)
            perror(path);
        close(fd);
    }
}

static const char *link_of(int fd) {
    static char to[4096];
    char name[64];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(name, to, sizeof(to) - 1);
    to[n < 0 ? 0 : n] = '\0';
    return to;
}

static void covered(int flags, const char *how) {
    char dir[] = "/tmp/docker_asks.XXXXXX", under[64], over[64], gone[80], fdname[64];
    MUST(mkdtemp(dir) != NULL, "mkdtemp");
    snprintf(under, sizeof(under), "%s/under", dir);
    snprintf(over, sizeof(over), "%s/over", dir);
    snprintf(gone, sizeof(gone), "%s (deleted)", under);
    write_file(under, "under");
    write_file(over, "over");
    int fd = open(under, flags);
    MUST(fd >= 0, "open");
    snprintf(fdname, sizeof(fdname), "/proc/self/fd/%d", fd);
    MUST(mount(over, fdname, NULL, MS_BIND, NULL) == 0, "a bind by descriptor");
    CHECK(strcmp(link_of(fd), under) == 0, "covered, %s: the link says %s", how, link_of(fd));
    MUST(umount2(under, MNT_DETACH) == 0, "umount");
    CHECK(strcmp(link_of(fd), under) == 0, "uncovered, %s: the link says %s", how, link_of(fd));
    MUST(unlink(under) == 0, "unlink");
    CHECK(strcmp(link_of(fd), gone) == 0, "removed, %s: the link says %s", how, link_of(fd));
    write_file(under, "another");
    CHECK(strcmp(link_of(fd), gone) == 0, "replaced, %s: the link says %s", how, link_of(fd));
    close(fd);
    unlink(under);
    unlink(over);
    rmdir(dir);
}

static int says[2], hears[2];

static void handler(int sig) {
    char c = sig == SIGUSR1 ? 'h' : '?';
    (void) !write(says[1], &c, 1);
}

// The first process of the namespace: does what it is told, one letter each.
static void first(void) {
    char c;
    sigset_t set;
    struct timespec limit = {.tv_sec = 3};
    setpgid(0, 0);
    while (read(hears[0], &c, 1) == 1) {
        switch (c) {
        case 'i':       // from inside
            kill(getpid(), SIGTERM);
            kill(getpid(), SIGKILL);
            raise(SIGTSTP);
            break;
        case 'b':
            sigemptyset(&set);
            sigaddset(&set, SIGTERM);
            sigaddset(&set, SIGHUP);
            sigprocmask(SIG_BLOCK, &set, NULL);
            break;
        case 'w':
            sigdelset(&set, SIGHUP);
            c = sigtimedwait(&set, NULL, &limit) == SIGTERM ? 'w' : 'x';
            break;
        case 'u':       // SIGHUP waits, and comes in
            sigfillset(&set);
            sigprocmask(SIG_UNBLOCK, &set, NULL);
            break;
        case 'h':
            signal(SIGUSR1, handler);
            break;
        case 'f':
            *(volatile int *) 8 = 1;
        }
        (void) !write(says[1], &c, 1);
    }
    _exit(7);
}

static char tell(char c) {
    char back = 0;
    if (c != 0 && write(hears[1], &c, 1) != 1)
        return 0;
    return read(says[0], &back, 1) == 1 ? back : 0;
}

static pid_t start(void) {
    MUST(pipe(says) == 0 && pipe(hears) == 0, "pipe");
    MUST(unshare(CLONE_NEWPID) == 0, "unshare(CLONE_NEWPID)");
    pid_t pid = fork();
    MUST(pid >= 0, "fork");
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(says[0]);
        close(hears[1]);
        first();
    }
    close(says[1]);
    close(hears[0]);
    return pid;
}

// (In a process of its own: one that has made a pid namespace makes no second.)
static void fault(void) {
    int status = 0;
    pid_t pid = start();
    CHECK(tell('f') == 0, "fault: it went on");
    MUST(waitpid(pid, &status, 0) == pid, "waitpid");
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV, "fault: status %#x", status);
    CHECK(unshare(CLONE_NEWPID) == -1 && errno == EINVAL, "fault: a second unshare(CLONE_NEWPID) did not say EINVAL");
}

static void signals(void) {
    int status = 0;
    pid_t pid = start();
    MUST(tell('a') == 'a', "the first process");
    const int none[] = {SIGTERM, SIGINT, SIGHUP, SIGPIPE, SIGUSR1, SIGALRM, SIGSEGV, SIGTSTP, SIGTTIN};
    for (size_t i = 0; i < sizeof(none) / sizeof(none[0]); i++) {
        kill(i & 1 ? pid : -pid, none[i]);
        usleep(10000);
        MUST(waitpid(pid, &status, WNOHANG | WUNTRACED) == 0, "default: signal %d from outside did something, status %#x", none[i], status);
    }
    CHECK(tell('i') == 'i', "default: signals from inside ended it");
    CHECK(tell('b') == 'b', "blocked: gone");
    kill(pid, SIGTERM);
    kill(pid, SIGHUP);
    char got = tell('w');
    CHECK(got == 'w', "blocked: a SIGTERM that is blocked was not kept (%c)", got ? got : '0');
    CHECK(tell('u') == 'u', "blocked: a SIGHUP let in with no handler ended it");
    CHECK(tell('h') == 'h', "handler: gone");
    kill(pid, SIGUSR1);
    got = tell(0);
    CHECK(got == 'h', "handler: it did not run (%c)", got ? got : '0');
    kill(pid, SIGKILL);
    MUST(waitpid(pid, &status, 0) == pid, "waitpid");
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "SIGKILL from outside: status %#x", status);
}

static const char *own_name(int s) {
    static char name[INET6_ADDRSTRLEN];
    struct sockaddr_in6 at;
    socklen_t len = sizeof(at);
    if (getsockname(s, (struct sockaddr *) &at, &len) < 0)
        return strerror(errno);
    return inet_ntop(AF_INET6, &at.sin6_addr, name, sizeof(name));
}

static void reconnect(void) {
    MUST(unshare(CLONE_NEWNET) == 0, "unshare(CLONE_NEWNET)");
    struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_port = htons(53), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    struct sockaddr_in four = {.sin_family = AF_INET, .sin_port = htons(53), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    MUST(s >= 0 && ioctl(s, SIOCSIFFLAGS, &up) == 0, "lo");
    MUST(connect(s, (struct sockaddr *) &six, sizeof(six)) == 0, "connect to ::1");
    CHECK(strcmp(own_name(s), "::1") == 0, "reconnect: connected to ::1 it is %s", own_name(s));
    MUST(connect(s, &none, sizeof(none)) == 0, "connect to nothing");
    CHECK(strcmp(own_name(s), "::") == 0, "reconnect: connected to nothing it is %s", own_name(s));
    MUST(connect(s, (struct sockaddr *) &four, sizeof(four)) == 0, "connect to 127.0.0.1");
    CHECK(strcmp(own_name(s), "::ffff:127.0.0.1") == 0, "reconnect: connected to 127.0.0.1 it is %s", own_name(s));
    close(s);
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    six.sin6_port = 0;
    MUST(bind(s, (struct sockaddr *) &six, sizeof(six)) == 0, "bind");
    six.sin6_port = htons(53);
    MUST(connect(s, (struct sockaddr *) &six, sizeof(six)) == 0 && connect(s, &none, sizeof(none)) == 0, "connect");
    CHECK(strcmp(own_name(s), "::1") == 0, "reconnect: one bound to ::1 is %s after", own_name(s));
    close(s);

    struct sockaddr_in at[2], from;
    int pair[2];
    socklen_t len = sizeof(from);
    char c;
    for (int i = 0; i < 2; i++) {
        at[i] = (struct sockaddr_in) {.sin_family = AF_INET, .sin_addr.s_addr = htonl(i ? 0x7f00000b : 0)};
        pair[i] = socket(AF_INET, SOCK_DGRAM, 0);
        len = sizeof(at[i]);
        MUST(bind(pair[i], (struct sockaddr *) &at[i], len) == 0 && getsockname(pair[i], (struct sockaddr *) &at[i], &len) == 0, "bind");
    }
    MUST(sendto(pair[0], "q", 1, 0, (struct sockaddr *) &at[1], sizeof(at[1])) == 1, "sendto");
    len = sizeof(from);
    MUST(recvfrom(pair[1], &c, 1, 0, (struct sockaddr *) &from, &len) == 1, "recvfrom");
    CHECK(from.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "answer: one bound to nothing asks from %s", inet_ntoa(from.sin_addr));
    MUST(sendto(pair[1], "a", 1, 0, (struct sockaddr *) &from, len) == 1, "sendto");
    MUST(recvfrom(pair[0], &c, 1, 0, (struct sockaddr *) &from, &len) == 1, "recvfrom");
    CHECK(from.sin_addr.s_addr == htonl(0x7f00000b) && from.sin_port == at[1].sin_port, "answer: from %s:%d", inet_ntoa(from.sin_addr), ntohs(from.sin_port));
    int l = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in there = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f00000b)};
    len = sizeof(there);
    MUST(bind(l, (struct sockaddr *) &there, len) == 0 && listen(l, 1) == 0 && getsockname(l, (struct sockaddr *) &there, &len) == 0, "listen");
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f00000c)};
    MUST(bind(t, (struct sockaddr *) &here, sizeof(here)) == 0 && connect(t, (struct sockaddr *) &there, sizeof(there)) == 0, "connect");
    len = sizeof(from);
    MUST(accept(l, (struct sockaddr *) &from, &len) >= 0, "accept");
    CHECK(from.sin_addr.s_addr == htonl(0x7f00000c), "answer: a connection from %s", inet_ntoa(from.sin_addr));
}

static int filter_set(int s, int option, const void *value, socklen_t len) {
    return setsockopt(s, SOL_SOCKET, option, value, len) < 0 ? errno : 0;
}

static void filter(void) {
    struct sock_filter drop = {.code = BPF_RET | BPF_K}, bad = {.code = 0xffff}, got[4] = {{0}};
    struct sock_fprog prog = {1, &drop}, wrong = {1, &bad}, none = {0, &drop};
    int one = 1;
    for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
        struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t len = sizeof(at);
        int s = socket(AF_INET, type, 0), c = socket(AF_INET, type | SOCK_NONBLOCK, 0);
        MUST(bind(s, (struct sockaddr *) &at, len) == 0 && getsockname(s, (struct sockaddr *) &at, &len) == 0, "bind");
        int e = filter_set(s, SO_DETACH_FILTER, &one, sizeof(one));
        CHECK(e == ENOENT, "filter: detaching none: errno %d", e);
        e = filter_set(s, SO_ATTACH_FILTER, &wrong, sizeof(wrong));
        CHECK(e == EINVAL, "filter: a wrong program: errno %d", e);
        e = filter_set(s, SO_ATTACH_FILTER, &none, sizeof(none));
        CHECK(e == EINVAL, "filter: an empty program: errno %d", e);
        e = filter_set(s, SO_ATTACH_FILTER, &prog, sizeof(int));
        CHECK(e == EINVAL, "filter: a short value: errno %d", e);
        e = filter_set(s, SO_ATTACH_FILTER, &prog, sizeof(prog));
        CHECK(e == 0, "filter: attach: errno %d", e);
        len = 4;
        CHECK(getsockopt(s, SOL_SOCKET, SO_GET_FILTER, got, &len) == 0 && len == 1 && got[0].code == drop.code && got[0].k == 0,
                "filter: SO_GET_FILTER says %d instructions", (int) len);
        if (type == SOCK_STREAM)
            MUST(listen(s, 4) == 0, "listen");
        (void) !connect(c, (struct sockaddr *) &at, sizeof(at));
        if (type == SOCK_DGRAM)
            (void) !send(c, "x", 1, 0);
        usleep(50000);
        e = filter_set(s, SO_DETACH_FILTER, &one, sizeof(one));
        CHECK(e == 0, "filter: detach: errno %d", e);
        struct pollfd p = {.fd = s, .events = POLLIN};
        int n = poll(&p, 1, type == SOCK_STREAM ? 5000 : 200);
        CHECK(n == (type == SOCK_STREAM), "filter: after it, poll of a type %d socket says %d", type, n);
        e = filter_set(s, SO_ATTACH_FILTER, &prog, sizeof(prog)) | filter_set(s, SO_LOCK_FILTER, &one, sizeof(one));
        CHECK(e == 0, "filter: attach and lock: errno %d", e);
        e = filter_set(s, SO_DETACH_FILTER, &one, sizeof(one));
        CHECK(e == EPERM, "filter: detaching a locked one: errno %d", e);
        close(s);
        close(c);
    }
}

int main(void) {
    alarm(60);
    if (geteuid() != 0) {
        char map[64];
        uid_t uid = getuid();
        gid_t gid = getgid();
        if (unshare(CLONE_NEWUSER) != 0) {
            printf(NAME ": SKIP (no user namespaces)\n");
            return 77;
        }
        write_file("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %u 1", uid);
        write_file("/proc/self/uid_map", map);
        snprintf(map, sizeof(map), "0 %u 1", gid);
        write_file("/proc/self/gid_map", map);
    }
    MUST(unshare(CLONE_NEWNS) == 0 && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0, "a mount namespace");
    covered(O_RDONLY, "O_RDONLY");
    covered(O_PATH, "O_PATH");
    fflush(stdout);
    reconnect();
    filter();
    pid_t other = fork();
    if (other == 0) {
        failures = 0;
        fault();
        fflush(stdout);
        _exit(failures != 0);
    }
    int status = 1;
    MUST(other > 0 && waitpid(other, &status, 0) == other, "waitpid");
    failures += status != 0;
    signals();
    if (failures == 0)
        printf(NAME ": PASS\n");
    return failures != 0;
}
