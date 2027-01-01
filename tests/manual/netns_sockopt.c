// The IP, TCP and UDP options of a socket in a private network, as Linux 6.12 has them:
// what each says before it is set, what it takes, and what it says after. AOK's are not
// the host's TCP or UDP sockets there, and took nearly all of these without keeping them:
// TCP_KEEPIDLE was 0, TCP_NODELAY stayed off, and there was no option Linux has not.
// The same is asked of ordinary sockets ("here"), and of what an accepted one has of its
// listener's. IP_MTU is of a connection, and ENOTCONN without one.
#define _GNU_SOURCE
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test_common.h"

// `was` and `now`: a value, or the negated error.
struct row {
    int level, option, was, set, err, now;
};

static const struct row tcp[] = {
    {IPPROTO_TCP, TCP_NODELAY, 0, 5, 0, 1},
    {IPPROTO_TCP, TCP_CORK, 0, 1, 0, 1},
    {IPPROTO_TCP, TCP_KEEPIDLE, 7200, 33, 0, 33},
    {IPPROTO_TCP, TCP_KEEPIDLE, 33, 0, EINVAL, 33},
    {IPPROTO_TCP, TCP_KEEPIDLE, 33, 40000, EINVAL, 33},
    {IPPROTO_TCP, TCP_KEEPINTVL, 75, 11, 0, 11},
    {IPPROTO_TCP, TCP_KEEPINTVL, 11, 0, EINVAL, 11},
    {IPPROTO_TCP, TCP_KEEPCNT, 9, 4, 0, 4},
    {IPPROTO_TCP, TCP_KEEPCNT, 4, 128, EINVAL, 4},
    {IPPROTO_TCP, TCP_SYNCNT, 6, 3, 0, 3},
    {IPPROTO_TCP, TCP_LINGER2, 60, 7, 0, 7},
    {IPPROTO_TCP, TCP_DEFER_ACCEPT, 0, 3, 0, 3},
    {IPPROTO_TCP, TCP_WINDOW_CLAMP, 0, 4000, 0, 4000},
    {IPPROTO_TCP, TCP_USER_TIMEOUT, 0, 900, 0, 900},
    {IPPROTO_TCP, TCP_USER_TIMEOUT, 900, -1, EINVAL, 900},
    {IPPROTO_TCP, TCP_QUICKACK, 1, 0, 0, 0},
    {IPPROTO_TCP, TCP_MAXSEG, 536, 1000, 0, 1000},
    {IPPROTO_TCP, TCP_FASTOPEN, 0, 5, 0, 5},
    {IPPROTO_TCP, TCP_NOTSENT_LOWAT, 0, 1234, 0, 1234},
    {IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 0, 1, 0, 1},
    {IPPROTO_TCP, 999, -ENOPROTOOPT, 1, ENOPROTOOPT, -ENOPROTOOPT},
    {IPPROTO_IP, IP_TTL, 64, 9, 0, 9},
    {IPPROTO_IP, IP_TTL, 9, 0, EINVAL, 9},
    {IPPROTO_IP, IP_TTL, 9, -1, 0, 64},
    {IPPROTO_IP, IP_TOS, 0, 16, 0, 16},
    {IPPROTO_IP, IP_TOS, 16, 19, 0, 16},
    {IPPROTO_IP, IP_RECVTOS, 0, 1, 0, 1},
    {IPPROTO_IP, IP_RECVERR, 0, 1, 0, 1},
    {IPPROTO_IP, IP_MTU_DISCOVER, 1, 2, 0, 2},
    {IPPROTO_IP, IP_FREEBIND, 0, 1, 0, 1},
    {IPPROTO_IP, IP_TRANSPARENT, 0, 1, 0, 1},
    {IPPROTO_IP, IP_PKTINFO, 0, 1, 0, 1},
    {IPPROTO_IP, 999, -ENOPROTOOPT, 1, ENOPROTOOPT, -ENOPROTOOPT},
};
static const struct row tcp6[] = {
    {IPPROTO_IPV6, IPV6_UNICAST_HOPS, 64, 9, 0, 9},
    {IPPROTO_IPV6, IPV6_TCLASS, 0, 32, 0, 32},
    {IPPROTO_IPV6, IPV6_MTU_DISCOVER, 1, 2, 0, 2},
    {IPPROTO_IPV6, IPV6_RECVTCLASS, 0, 1, 0, 1},
    {IPPROTO_IPV6, IPV6_RECVERR, 0, 1, 0, 1},
    {IPPROTO_IPV6, 999, -ENOPROTOOPT, 1, ENOPROTOOPT, -ENOPROTOOPT},
};
static const struct row udp[] = {
    {IPPROTO_IP, IP_TTL, 64, 9, 0, 9},
    {IPPROTO_IP, IP_TOS, 0, 16, 0, 16},
    {IPPROTO_IP, IP_RECVTOS, 0, 1, 0, 1},
    {IPPROTO_IP, IP_RECVERR, 0, 1, 0, 1},
    {IPPROTO_IP, IP_MTU_DISCOVER, 1, 2, 0, 2},
    {IPPROTO_IP, IP_FREEBIND, 0, 1, 0, 1},
    {IPPROTO_IP, IP_PKTINFO, 0, 1, 0, 1},
    {IPPROTO_IP, IP_RECVTTL, 0, 1, 0, 1},
    {IPPROTO_IP, 999, -ENOPROTOOPT, 1, ENOPROTOOPT, -ENOPROTOOPT},
    {IPPROTO_UDP, 1 /* UDP_CORK */, 0, 1, 0, 1},
    {IPPROTO_UDP, 103 /* UDP_SEGMENT */, 0, 500, 0, 500},
    {IPPROTO_UDP, 104 /* UDP_GRO */, 0, 1, 0, 1},
};
static const struct row udp6[] = {
    {IPPROTO_TCP, TCP_NODELAY, -ENOPROTOOPT, 1, ENOPROTOOPT, -ENOPROTOOPT},
    {IPPROTO_IPV6, IPV6_UNICAST_HOPS, 64, 9, 0, 9},
    {IPPROTO_IPV6, IPV6_TCLASS, 0, 32, 0, 32},
    {IPPROTO_IPV6, IPV6_MTU_DISCOVER, 1, 2, 0, 2},
    {IPPROTO_IPV6, IPV6_RECVTCLASS, 0, 1, 0, 1},
    {IPPROTO_IPV6, IPV6_RECVERR, 0, 1, 0, 1},
    {IPPROTO_IPV6, IPV6_RECVPKTINFO, 0, 1, 0, 1},
    {IPPROTO_IPV6, IPV6_RECVHOPLIMIT, 0, 1, 0, 1},
};

static int get(int s, int level, int option) {
    int v = -77;
    socklen_t len = sizeof(v);
    return getsockopt(s, level, option, &v, &len) < 0 ? -errno : v;
}

static void rows(const char *net, const char *kind, int s, const struct row *row, size_t count) {
    char what[96];
    for (size_t i = 0; i < count; i++, row++) {
        snprintf(what, sizeof(what), "%s, %s, level %d, option %d set to %d", net, kind, row->level, row->option, row->set);
        const int was = get(s, row->level, row->option);
        const int err = setsockopt(s, row->level, row->option, &row->set, sizeof(row->set)) < 0 ? errno : 0;
        const int now = get(s, row->level, row->option);
        if (err == EPERM && geteuid() != 0)
            continue;       // (IP_TRANSPARENT)
        if (was != row->was || err != row->err || now != row->now)
            failf(what, (uint64_t) was, (uint64_t) err, (uint64_t) now, (uint64_t) row->was, (uint64_t) row->err, (uint64_t) row->now);
        test_logf("  %-60s %d %d %d\n", what, was, err, now);
    }
}
#define ROWS(net, kind, s, t) rows(net, kind, s, t, sizeof(t) / sizeof(t[0]))

static void congestion(const char *net, int s) {
    char name[16] = "";
    socklen_t len = sizeof(name);
    test_check_eq(net, (uint64_t) getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, name, &len), 0);
    test_check_eq("congestion: its length", len, 16);
    test_check_eq("congestion: has a name", name[0] != 0, 1);
    test_check_eq("congestion: reno", (uint64_t) setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "reno", 4), 0);
    len = sizeof(name);
    getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, name, &len);
    test_check_eq("congestion: is reno", (uint64_t) strcmp(name, "reno"), 0);
    test_check_eq("congestion: none such", setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, "nosuch", 6) < 0 ? errno : 0, ENOENT);
}

static void accepted(void) {
    static const struct { int level, option, value; } has[] = {
        {IPPROTO_TCP, TCP_NODELAY, 1}, {IPPROTO_TCP, TCP_KEEPIDLE, 33}, {IPPROTO_TCP, TCP_KEEPINTVL, 11},
        {IPPROTO_TCP, TCP_KEEPCNT, 4}, {SOL_SOCKET, SO_KEEPALIVE, 1}, {IPPROTO_TCP, TCP_SYNCNT, 3},
        {IPPROTO_TCP, TCP_LINGER2, 7}, {IPPROTO_TCP, TCP_USER_TIMEOUT, 900}, {IPPROTO_IP, IP_TTL, 9},
        {IPPROTO_IP, IP_RECVERR, 1}, {SOL_SOCKET, SO_OOBINLINE, 1},
        {IPPROTO_TCP, TCP_WINDOW_CLAMP, 40000}, {IPPROTO_TCP, TCP_CORK, 1}, {IPPROTO_IP, IP_RECVTOS, 1},
        {SOL_SOCKET, SO_BUSY_POLL, 0}, {SOL_SOCKET, SO_DONTROUTE, 1}, {IPPROTO_IP, IP_FREEBIND, 1},
    };
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(at);
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    for (size_t i = 0; i < sizeof(has) / sizeof(has[0]); i++)
        setsockopt(l, has[i].level, has[i].option, &has[i].value, sizeof(int));
    const int priority = 5;
    setsockopt(l, SOL_SOCKET, SO_PRIORITY, &priority, sizeof(priority));
    const struct linger linger = {1, 3};
    const struct timeval limit = {7, 0};
    const int buf = 20000;
    setsockopt(l, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
    setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    setsockopt(l, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    setsockopt(l, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    setsockopt(l, IPPROTO_TCP, TCP_CONGESTION, "reno", 4);
    test_check_eq("IP_MTU of none", (uint64_t) -get(c, IPPROTO_IP, 14), ENOTCONN);
    test_check_eq("listen", (uint64_t) bind(l, (void *) &at, len) | (uint64_t) listen(l, 1), 0);
    getsockname(l, (void *) &at, &len);
    test_check_eq("connect", (uint64_t) connect(c, (void *) &at, len), 0);
    int s = accept(l, NULL, NULL);
    for (size_t i = 0; i < sizeof(has) / sizeof(has[0]); i++) {
        char what[64];
        snprintf(what, sizeof(what), "accepted: level %d, option %d", has[i].level, has[i].option);
        test_check_eq(what, (uint64_t) get(s, has[i].level, has[i].option), (uint64_t) has[i].value);
    }
    test_check_eq("accepted: SO_PRIORITY", (uint64_t) get(s, SOL_SOCKET, SO_PRIORITY), 0);
    struct linger l2 = {0};
    struct timeval in = {0}, out = {0};
    char name[16] = "";
    len = sizeof(l2);
    getsockopt(s, SOL_SOCKET, SO_LINGER, &l2, &len);
    test_check_eq("accepted: SO_LINGER", l2.l_onoff != 0 ? l2.l_linger : -1, 3);
    len = sizeof(in);
    getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &in, &len);
    getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &out, &len);
    test_check_eq("accepted: SO_RCVTIMEO", in.tv_sec, 7);
    test_check_eq("accepted: SO_SNDTIMEO", out.tv_sec, 7);
    test_check_eq("accepted: SO_SNDBUF", (uint64_t) get(s, SOL_SOCKET, SO_SNDBUF), 40000);
    len = sizeof(name);
    getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, name, &len);
    test_check_eq("accepted: TCP_CONGESTION", (uint64_t) strcmp(name, "reno"), 0);
    test_check_eq("IP_MTU of a connection", get(c, IPPROTO_IP, 14) >= 1280, 1);
    close(s), close(c), close(l);
}

static void all(const char *net) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    ROWS(net, "tcp", s, tcp);
    congestion(net, s);
    close(s);
    s = socket(AF_INET6, SOCK_STREAM, 0);
    ROWS(net, "tcp of IPv6", s, tcp);
    ROWS(net, "tcp of IPv6", s, tcp6);
    close(s);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    ROWS(net, "udp", s, udp);
    close(s);
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    ROWS(net, "udp of IPv6", s, udp);
    ROWS(net, "udp of IPv6", s, udp6);
    close(s);
    accepted();
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    all("here");
    if (unshare(CLONE_NEWNET) != 0 && unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        printf("netns_sockopt: no network namespace (%s)\n", strerror(errno));
        return finish_suite("netns_sockopt");
    }
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    test_check_eq("lo up", (uint64_t) ioctl(s, SIOCSIFFLAGS, &lo), 0);
    close(s);
    all("private");
    return finish_suite("netns_sockopt");
}
