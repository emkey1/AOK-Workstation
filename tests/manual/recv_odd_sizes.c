// recv_odd_sizes.c -- receiving with no room, too little room, and none given.
//
// pasta looks at what a UDP socket has with recvmsg(MSG_PEEK) and no iovec at
// all, reads a cut-off datagram's length with MSG_TRUNC, and adds each TCP
// socket to an edge-triggered epoll before it connects it. In AOK the first was
// EINVAL, the second was the length of what had been copied, and the third
// reported the hangup an unconnected socket has after the connect as well. And
// reading nothing from a socket (read with a size of 0) waited for data.
//
// Expectations measured on Linux 6.12 (x86-64, and -m32).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

static void ck(const char *kind, const char *what, long got, long want) {
    if (got != want) {
        printf("%s: %s: got %ld, want %ld\n", kind, what, got, want);
        failures++;
    }
}

static long res(long r) {
    return r < 0 ? -errno : r;
}

enum { UDP, UNIX_DGRAM, UNIX_STREAM, TCP };
static const char *const names[] = {"udp", "unix dgram", "unix stream", "tcp"};

// f[0] sends to f[1].
static void make_pair(int kind, int f[2]) {
    if (kind == UNIX_DGRAM || kind == UNIX_STREAM) {
        ck(names[kind], "socketpair",
                res(socketpair(AF_UNIX, kind == UNIX_DGRAM ? SOCK_DGRAM : SOCK_STREAM, 0, f)), 0);
        return;
    }
    const int type = kind == UDP ? SOCK_DGRAM : SOCK_STREAM;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int q = socket(AF_INET, type, 0);
    ck(names[kind], "bind", res(bind(q, (struct sockaddr *) &a, len)), 0);
    getsockname(q, (struct sockaddr *) &a, &len);
    if (kind == TCP)
        listen(q, 1);
    f[0] = socket(AF_INET, type, 0);
    ck(names[kind], "connect", res(connect(f[0], (struct sockaddr *) &a, len)), 0);
    f[1] = q;
    if (kind == TCP) {
        f[1] = accept(q, NULL, NULL);
        close(q);
    }
}

static void wait_for(int s) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    poll(&p, 1, 3000);
}

static void sizes(int kind) {
    const char *n = names[kind];
    const int stream = kind == UNIX_STREAM || kind == TCP, now = MSG_DONTWAIT;
    int f[2];
    char b[8];
    make_pair(kind, f);
    struct sockaddr_in from;
    struct msghdr m = {0}, none = {0};
    if (kind == UDP)
        m.msg_name = &from, m.msg_namelen = sizeof(from);
    ck(n, "no buffers, nothing there", res(recvmsg(f[1], &m, MSG_PEEK | now)), -EAGAIN);
    ck(n, "sending no buffers", res(sendmsg(f[0], &none, 0)), 0);
    if (stream)
        usleep(20000);
    else
        wait_for(f[1]);
    ck(n, "and receiving them", res(recvmsg(f[1], &none, now)), stream ? -EAGAIN : 0);

    ck(n, "send", res(send(f[0], "abc", 3, 0)), 3);
    wait_for(f[1]);
    if (kind == UDP)
        m.msg_namelen = sizeof(from);
    m.msg_flags = 0;
    ck(n, "a look with no buffers", res(recvmsg(f[1], &m, MSG_PEEK | now)), 0);
    ck(n, "its flags", m.msg_flags, stream ? 0 : MSG_TRUNC);
    ck(n, "who from", m.msg_namelen, kind == UDP ? sizeof(from) : 0);
    ck(n, "its iovec count", m.msg_iovlen, 0);
    ck(n, "a look at the length", res(recvmsg(f[1], &m, MSG_PEEK | MSG_TRUNC | now)), stream ? 0 : 3);
    struct mmsghdr mm = {0};
    ck(n, "recvmmsg with no buffers", res(recvmmsg(f[1], &mm, 1, MSG_PEEK | now, NULL)), 1);

    struct iovec two = {b, 2};
    m = (struct msghdr) {.msg_iov = &two, .msg_iovlen = 1};
    ck(n, "room for two of three", res(recvmsg(f[1], &m, MSG_PEEK | now)), 2);
    ck(n, "flags then", m.msg_flags, stream ? 0 : MSG_TRUNC);
    m.msg_flags = 0;
    ck(n, "two of three, with MSG_TRUNC", res(recvmsg(f[1], &m, MSG_PEEK | MSG_TRUNC | now)), stream ? 2 : 3);
    ck(n, "flags with MSG_TRUNC", m.msg_flags, stream ? 0 : MSG_TRUNC);
    ck(n, "recv of two, with MSG_TRUNC", res(recv(f[1], b, 2, MSG_PEEK | MSG_TRUNC | now)), stream ? 2 : 3);
    ck(n, "recv of none", res(recv(f[1], b, 0, MSG_PEEK | now)), 0);
    ck(n, "all of it is still there", res(recv(f[1], b, 8, now)), 3);
    ck(n, "recv of none, with none there", res(recv(f[1], b, 0, now)), -EAGAIN);
    alarm(10);
    ck(n, "read of none does not wait", res(read(f[1], b, 0)), 0);
    alarm(0);
    close(f[0]);
    close(f[1]);
}

static int events(int ep, int ms) {
    struct epoll_event e = {0};
    int n = epoll_wait(ep, &e, 1, ms);
    return n == 1 ? (int) e.events : n;
}

// A connection to an address where nobody answers: connecting, for as long as
// this looks, and nothing to report.
static void connecting(void) {
    for (int order = 0; order < 4; order++)
        for (int edge = 0; edge < 2; edge++) {
            char what[64];
            snprintf(what, sizeof(what), "connecting, way %d%s", order, edge ? ", edge-triggered" : "");
            int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), ep = epoll_create1(0);
            struct epoll_event e = {.events = EPOLLOUT | EPOLLRDHUP | (edge ? EPOLLET : 0)};
            struct sockaddr_in any = {.sin_family = AF_INET}, a = {.sin_family = AF_INET, .sin_port = htons(80)};
            inet_pton(AF_INET, "10.255.255.1", &a.sin_addr);
            if (order == 3)
                ck(what, "bind", res(bind(s, (struct sockaddr *) &any, sizeof(any))), 0);
            if (order != 1)
                ck(what, "epoll_ctl", res(epoll_ctl(ep, EPOLL_CTL_ADD, s, &e)), 0);
            if (order == 2)
                ck(what, "before the connect", events(ep, 0), EPOLLOUT | EPOLLHUP);
            long r = res(connect(s, (struct sockaddr *) &a, sizeof(a)));
            if (r == -ENETUNREACH || r == -EHOSTUNREACH) {
                printf("recv_odd_sizes: note: no route to a network, so no connection to wait for\n");
                close(s);
                close(ep);
                return;
            }
            ck(what, "connect", r, -EINPROGRESS);
            if (order == 1)
                ck(what, "epoll_ctl", res(epoll_ctl(ep, EPOLL_CTL_ADD, s, &e)), 0);
            // (Somewhere that answers for every address has refused it, or taken it.)
            struct pollfd p = {.fd = s, .events = POLLOUT | POLLIN};
            int first = events(ep, 0);
            poll(&p, 1, 0);
            if (p.revents == 0)
                ck(what, "at once", first, 0);
            int later = events(ep, 60);
            poll(&p, 1, 0);
            if (p.revents == 0)
                ck(what, "a little later", later, 0);
            close(s);
            close(ep);
        }
}

int main(void) {
    for (int kind = UDP; kind <= TCP; kind++)
        sizes(kind);
    connecting();
    printf("recv_odd_sizes: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
