// tcp_ends.c -- what a TCP socket says as its connection ends, in a private
// network namespace and on the machine's loopback.
//
// An end whose peer has closed is not hung up: it can still write, and is told
// of the peer's absence by the reset its first write brings. It is hung up when
// both directions are done, or it is reset, which a peer that closes with bytes
// unread does too. In a private namespace AOK took each for a hangup, and lost
// the reset: pasta answered that by breaking off the connection it was passing
// on, so what it forwarded to a server inside it came out as "connection reset".
//
// Expectations measured on Linux 6.12 (x86-64, and -m32).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static const char *where;
static bool private;
static int q, f[2];
static struct sockaddr_in at = {.sin_family = AF_INET};

// For a run that stops: what it was at. (One did, on an iPad on 2026-12-29, and
// left nothing to go by.)
static const char *volatile at_what = "the start", *volatile at_step = "";

static void stopped(int sig) {
    const char *const said[] = {"tcp_ends: stopped ", where != NULL ? where : "", ", at: ", at_what, ": ", at_step, "\n"};
    for (size_t i = 0; i < sizeof(said) / sizeof(said[0]); i++)
        (void) !write(1, said[i], strlen(said[i]));
    signal(sig, SIG_DFL);
    raise(sig);
}

static long res(long r) {
    return r < 0 ? -errno : r;
}

static int epolled(int s) {
    int e = epoll_create1(0);
    struct epoll_event v = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP};
    epoll_ctl(e, EPOLL_CTL_ADD, s, &v);
    v.events = 0;
    epoll_wait(e, &v, 1, 50);
    close(e);
    return (int) v.events;
}

static int polled(int s) {
    struct pollfd p = {s, POLLIN | POLLOUT | POLLRDHUP, 0};
    poll(&p, 1, 0);
    return p.revents;
}

static void ck(const char *what, const char *step, long got, long want) {
    at_what = what;
    at_step = step;
    if (got != want) {
        printf("%s: %s: %s: got %ld (%#lx), want %ld (%#lx)\n", where, what, step, got, got, want, want);
        failures++;
    }
}

static void connected(void) {
    at_step = "done, and then connect";
    f[0] = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(f[0], (struct sockaddr *) &at, sizeof(at)) < 0)
        perror("connect");
    at_step = "done, and then accept";
    f[1] = accept(q, NULL, NULL);
    at_step = "done, and the next accepted";
}

struct ends {
    int events, error, recv, send, again, after, recv_after, peer, shut;
};

// `theirs`: a state the host's own TCP decides on the machine's network, where
// what comes after the first write is a little different.
static void look(const char *what, struct ends want, bool theirs) {
    char b[9];
    usleep(20000);
    ck(what, "epoll", epolled(f[0]), want.events);
    ck(what, "poll", polled(f[0]), want.events);
    int error = 0;
    socklen_t len = sizeof(error);
    getsockopt(f[0], SOL_SOCKET, SO_ERROR, &error, &len);
    ck(what, "SO_ERROR", error, want.error);
    ck(what, "recv", res(recv(f[0], b, 9, MSG_DONTWAIT)), want.recv);
    ck(what, "send", res(send(f[0], "x", 1, 0)), want.send);
    usleep(20000);
    if (private || !theirs) {
        ck(what, "a second send", res(send(f[0], "x", 1, 0)), want.again);
        ck(what, "epoll then", epolled(f[0]), want.after);
        ck(what, "recv then", res(recv(f[0], b, 9, MSG_DONTWAIT)), want.recv_after);
        struct sockaddr_in p;
        len = sizeof(p);
        ck(what, "getpeername", res(getpeername(f[0], (struct sockaddr *) &p, &len)), want.peer);
        ck(what, "shutdown", res(shutdown(f[0], SHUT_WR)), want.shut);
        struct linger off = {0};
        ck(what, "SO_LINGER", res(setsockopt(f[0], SOL_SOCKET, SO_LINGER, &off, sizeof(off))), 0);
    }
    close(f[0]);
    if (f[1] >= 0)
        close(f[1]);
}

static void gone(void) {
    close(f[1]);
    f[1] = -1;
}

static void states(void) {
    enum { IN = EPOLLIN, OUT = EPOLLOUT, ERR = EPOLLERR, HUP = EPOLLHUP, RD = EPOLLRDHUP, OVER = IN | OUT | HUP | RD };
    socklen_t len = sizeof(at);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    at.sin_port = 0;
    q = socket(AF_INET, SOCK_STREAM, 0);
    bind(q, (struct sockaddr *) &at, len);
    getsockname(q, (struct sockaddr *) &at, &len);
    listen(q, 9);

    connected();
    look("connected", (struct ends) {OUT, 0, -EAGAIN, 1, 1, OUT, -EAGAIN, 0, 0}, false);
    connected();
    shutdown(f[1], SHUT_WR);
    look("the peer has shut its writing", (struct ends) {IN | OUT | RD, 0, 0, 1, 1, IN | OUT | RD, 0, 0, 0}, false);
    connected();
    gone();
    look("the peer has closed", (struct ends) {IN | OUT | RD, 0, 0, 1, -EPIPE, OVER, 0, -ENOTCONN, -ENOTCONN}, true);
    connected();
    (void) !write(f[1], "abc", 3);
    gone();
    look("the peer wrote and closed", (struct ends) {IN | OUT | RD, 0, 3, 1, -EPIPE, OVER, 0, -ENOTCONN, -ENOTCONN}, true);
    connected();
    (void) !write(f[0], "abc", 3);
    usleep(20000);
    gone();
    look("the peer closed with bytes unread",
            (struct ends) {OVER | ERR, ECONNRESET, 0, -EPIPE, -EPIPE, OVER, 0, -ENOTCONN, -ENOTCONN}, true);
    connected();
    struct linger now = {1, 0};
    setsockopt(f[1], SOL_SOCKET, SO_LINGER, &now, sizeof(now));
    gone();
    look("the peer reset it",
            (struct ends) {OVER | ERR, ECONNRESET, 0, -EPIPE, -EPIPE, OVER, 0, -ENOTCONN, -ENOTCONN}, true);
    connected();
    shutdown(f[0], SHUT_WR);
    look("own writing shut", (struct ends) {OUT, 0, -EAGAIN, -EPIPE, -EPIPE, OUT, -EAGAIN, 0, 0}, false);
    connected();
    shutdown(f[0], SHUT_WR);
    gone();
    look("own writing shut and the peer closed",
            (struct ends) {OVER, 0, 0, -EPIPE, -EPIPE, OVER, 0, -ENOTCONN, -ENOTCONN}, false);
    connected();
    shutdown(f[0], SHUT_WR);
    shutdown(f[1], SHUT_WR);
    look("both have shut their writing",
            (struct ends) {OVER, 0, 0, -EPIPE, -EPIPE, OVER, 0, -ENOTCONN, -ENOTCONN}, false);
    connected();
    shutdown(f[0], SHUT_RD);
    look("own reading shut", (struct ends) {IN | OUT | RD, 0, 0, 1, 1, IN | OUT | RD, 0, 0, 0}, false);
    connected();
    shutdown(f[1], SHUT_RD);
    look("the peer has shut its reading", (struct ends) {OUT, 0, -EAGAIN, 1, 1, OUT, -EAGAIN, 0, 0}, true);

    // An error is said once, by whichever call comes first.
    connected();
    (void) !write(f[0], "abc", 3);
    usleep(20000);
    gone();
    usleep(20000);
    char b[4];
    ck("a reset", "recv", res(recv(f[0], b, 4, MSG_DONTWAIT)), -ECONNRESET);
    ck("a reset", "recv again", res(recv(f[0], b, 4, MSG_DONTWAIT)), 0);
    close(f[0]);
    close(q);
}

// The numbers of IPv4's level: in a byte as in an int, and the TTL's range.
static void options(int type) {
    int s = socket(AF_INET, type, 0);
    unsigned char byte = 77;
    int v = -7;
    socklen_t len = sizeof(v);
    const char *what = type == SOCK_STREAM ? "tcp" : "udp";
    ck(what, "IP_TTL in a byte", res(setsockopt(s, IPPROTO_IP, IP_TTL, &byte, 1)), 0);
    getsockopt(s, IPPROTO_IP, IP_TTL, &v, &len);
    ck(what, "is kept", v, 77);
    static const int refused[] = {0, 256, -2};
    for (int i = 0; i < 3; i++) {
        ck(what, "IP_TTL out of range", res(setsockopt(s, IPPROTO_IP, IP_TTL, &refused[i], 4)), -EINVAL);
    }
    v = -1;
    ck(what, "IP_TTL -1", res(setsockopt(s, IPPROTO_IP, IP_TTL, &v, 4)), 0);
    getsockopt(s, IPPROTO_IP, IP_TTL, &v, &len);
    ck(what, "is the system's", v, 64);
    byte = 1;
    ck(what, "IP_RECVTTL in a byte", res(setsockopt(s, IPPROTO_IP, IP_RECVTTL, &byte, 1)), 0);
    ck(what, "IP_TTL in none", res(setsockopt(s, IPPROTO_IP, IP_TTL, &byte, 0)), -EINVAL);
    close(s);
}

// IP_PKTINFO and IPV6_RECVPKTINFO: where a datagram was sent to, and by which way.
static void sent_to(int family) {
    const char *what = family == AF_INET ? "udp" : "udp6";
    int s = socket(family, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0), on = 1, off = 0;
    struct sockaddr_storage any = {.ss_family = family};
    socklen_t len = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (family == AF_INET6) {
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
        ck(what, "IPV6_RECVPKTINFO", res(setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on))), 0);
    }
    ck(what, "IP_PKTINFO", res(setsockopt(s, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on))), 0);
    ck(what, "bind", res(bind(s, (struct sockaddr *) &any, len)), 0);
    len = sizeof(any);
    getsockname(s, (struct sockaddr *) &any, &len);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = ((struct sockaddr_in *) &any)->sin_port,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    ck(what, "sendto", res(sendto(c, "abc", 3, 0, (struct sockaddr *) &to, sizeof(to))), 3);
    // Without asking who from.
    char b[8];
    union { struct cmsghdr align; char bytes[256]; } control;
    struct iovec io = {b, sizeof(b)};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = sizeof(control)};
    ck(what, "recvmsg", res(recvmsg(s, &m, 0)), 3);
    bool four = false, six = false;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h != NULL; h = CMSG_NXTHDR(&m, h)) {
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo info;
            memcpy(&info, CMSG_DATA(h), sizeof(info));
            four = info.ipi_addr.s_addr == htonl(INADDR_LOOPBACK) && info.ipi_ifindex == (int) if_nametoindex("lo");
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO) {
            struct in6_pktinfo info;
            memcpy(&info, CMSG_DATA(h), sizeof(info));
            six = IN6_IS_ADDR_V4MAPPED(&info.ipi6_addr) && info.ipi6_ifindex == if_nametoindex("lo") &&
                memcmp(&info.ipi6_addr.s6_addr[12], &to.sin_addr, 4) == 0;
        }
    }
    ck(what, "says where it was sent to", four, 1);
    ck(what, "says so in IPv6's terms", six, family == AF_INET6);
    close(s);
    close(c);
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        (void) !write(fd, text, strlen(text));
        close(fd);
    }
}

static void all(const char *name) {
    where = name;
    states();
    options(SOCK_STREAM);
    options(SOCK_DGRAM);
    sent_to(AF_INET);
    sent_to(AF_INET6);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGALRM, stopped);
    alarm(60);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(50);      // (a child has none of its parent's)
        char map[64];
        const unsigned uid = geteuid(), gid = getegid();
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0)
            _exit(77);
        put("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %u 1", uid);
        put("/proc/self/uid_map", map);
        snprintf(map, sizeof(map), "0 %u 1", gid);
        put("/proc/self/gid_map", map);
        struct ifreq lo = {0};
        strcpy(lo.ifr_name, "lo");
        lo.ifr_flags = IFF_UP;
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (ioctl(s, SIOCSIFFLAGS, &lo) < 0)
            _exit(77);
        close(s);
        private = true;
        all("in a new network namespace");
        fflush(stdout);
        _exit(failures != 0);
    }
    int status;
    at_what = "waiting for the namespace's part";
    waitpid(pid, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
        printf("tcp_ends: note: no namespaces here, so only the machine's network\n");
    else if (status != 0)
        failures++;
    all("on the machine's network");
    printf("tcp_ends: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
