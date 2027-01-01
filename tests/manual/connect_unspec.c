// connect(2) with AF_UNSPEC: a socket lets go of its peer. getaddrinfo and
// resolvers connect one datagram socket to one address after another this way.
//
// AOK refused the address family, EINVAL, whatever the socket. Written against
// Linux 6.18.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "test_common.h"

#define E(call) ((call) < 0 ? errno : 0)

static int let_go(int fd) {
    struct sockaddr_storage none;
    memset(&none, 0, sizeof(none));
    none.ss_family = AF_UNSPEC;
    return E(connect(fd, (void *) &none, sizeof(struct sockaddr_in)));
}

// Where tcp_again's two ends are: connect_unspec_net.c has them elsewhere.
static void nowhere_else(void) {}
static void (*at_server)(void) = nowhere_else, (*at_client)(void) = nowhere_else;
static const char *server_ip = "127.0.0.1", *client_ip = "127.0.0.1", *where = "TCP";

static int at_ip(int fd, struct sockaddr_in *in, const char *ip) {
    socklen_t len = sizeof(*in);
    memset(in, 0, sizeof(*in));
    in->sin_family = AF_INET;
    inet_pton(AF_INET, ip, &in->sin_addr);
    return bind(fd, (void *) in, len) < 0 ? -1 : getsockname(fd, (void *) in, &len);
}

static int here(int fd, struct sockaddr_in *in) {
    socklen_t len = sizeof(*in);
    memset(in, 0, sizeof(*in));
    in->sin_family = AF_INET;
    in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return bind(fd, (void *) in, len) < 0 ? -1 : getsockname(fd, (void *) in, &len);
}

static int peer(int fd) {
    struct sockaddr_storage at;
    socklen_t len = sizeof(at);
    return E(getpeername(fd, (void *) &at, &len));
}

static void udp(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0), a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in at_s, at_a, at_b;
    char buf[8];
    test_check_eq("UDP: bind", here(s, &at_s) | here(a, &at_a) | here(b, &at_b), 0);
    test_check_eq("UDP: never connected", let_go(s), 0);
    test_check_eq("UDP: connect", E(connect(s, (void *) &at_a, sizeof(at_a))), 0);
    test_check_eq("UDP: its peer", peer(s), 0);
    test_check_eq("UDP: let go", let_go(s), 0);
    test_check_eq("UDP: no peer", peer(s), ENOTCONN);
    test_check_eq("UDP: send to none", E(send(s, "x", 1, 0)), EDESTADDRREQ);
    test_check_eq("UDP: send to another", E(sendto(s, "yz", 2, 0, (void *) &at_b, sizeof(at_b))), 0);
    test_check_eq("UDP: which gets it", recv(b, buf, sizeof(buf), 0), 2);
    // While connected it would hear only from its peer.
    if (here(s, &at_s) < 0) {
        socklen_t len = sizeof(at_s);
        getsockname(s, (void *) &at_s, &len);
    }
    at_s.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    test_check_eq("UDP: send to it", E(sendto(b, "abc", 3, 0, (void *) &at_s, sizeof(at_s))), 0);
    test_check_eq("UDP: and it hears", recv(s, buf, sizeof(buf), 0), 3);
    test_check_eq("UDP: connect again", E(connect(s, (void *) &at_b, sizeof(at_b))), 0);
    test_check_eq("UDP: send", E(send(s, "x", 1, 0)), 0);
    test_check_eq("UDP: a short address", E(connect(s, (void *) &at_b, 1)), EINVAL);
    close(s), close(a), close(b);
}

static void unix_sockets(void) {
    int pair[2];
    test_check_eq("unix: pair", socketpair(AF_UNIX, SOCK_DGRAM, 0, pair), 0);
    test_check_eq("unix: let go", let_go(pair[0]), 0);
    test_check_eq("unix: no peer", peer(pair[0]), ENOTCONN);
    test_check_eq("unix: send to none", E(send(pair[0], "x", 1, 0)), ENOTCONN);
    close(pair[0]), close(pair[1]);
    int stream = socket(AF_UNIX, SOCK_STREAM, 0);
    test_check_eq("unix: a stream", let_go(stream), EINVAL);
    close(stream);
}

static void tcp(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0), s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at;
    test_check_eq("TCP: listen", here(listener, &at) | listen(listener, 1), 0);
    test_check_eq("TCP: never connected", let_go(s), 0);
    test_check_eq("TCP: connect", E(connect(s, (void *) &at, sizeof(at))), 0);
    test_check_eq("TCP: its peer", peer(s), 0);
    close(s), close(listener);
}

static int so_error(int fd) {
    int err = -1;
    socklen_t len = sizeof(err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
    return err;
}

static int looks(int fd) {
    struct pollfd p = {fd, POLLIN | POLLOUT | POLLRDHUP, 0};
    poll(&p, 1, 0);
    return p.revents;
}

// The ways a connection can be when it is let go of, and then the same socket again.
static void tcp_again(void) {
    static const char *const ways[] = {"as it is", "bound", "closed by the other end", "with something unread",
        "shut for writing", "finished both ways"};
    at_server();
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at;
    test_check_eq("TCP: listen", at_ip(listener, &at, server_ip) | listen(listener, 8), 0);
    at_client();
    for (int way = 0; way < 6; way++) {
        char name[80], buf[8];
#define SAY(what) (snprintf(name, sizeof(name), "%s, %s: %s", where, ways[way], what), name)
        int s = socket(AF_INET, SOCK_STREAM, 0), on = 1;
        struct sockaddr_in own = {0}, now = {0};
        socklen_t len = sizeof(now);
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
        if (way == 1)
            test_check_eq(SAY("bind"), at_ip(s, &own, client_ip), 0);
        test_check_eq(SAY("connect"), E(connect(s, (void *) &at, sizeof(at))), 0);
        int c = accept(listener, NULL, NULL);
        if (way == 3)
            test_check_eq(SAY("write"), write(c, "abc", 3), 3);
        if (way >= 4)
            shutdown(s, SHUT_WR);
        if (way == 5)
            test_check_eq(SAY("its end"), read(c, buf, 8), 0);
        if (way == 2 || way == 5)
            close(c);
        usleep(50000);
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET};
        epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev);
        epoll_wait(ep, &ev, 1, 0);

        const int reset = way != 5;
        test_check_eq(SAY("let go"), let_go(s), 0);
        test_check_eq(SAY("no peer"), peer(s), ENOTCONN);
        test_check_eq(SAY("poll"), looks(s), POLLOUT | POLLHUP | (reset ? POLLERR : 0));
        test_check_eq(SAY("an event"), epoll_wait(ep, &ev, 1, 1000), 1);
        test_check_eq(SAY("which"), ev.events, EPOLLOUT | EPOLLHUP | (reset ? EPOLLERR : 0));
        test_check_eq(SAY("recv"), E(recv(s, buf, 8, MSG_DONTWAIT)), reset ? ECONNRESET : ENOTCONN);
        test_check_eq(SAY("recv again"), E(recv(s, buf, 8, MSG_DONTWAIT)), ENOTCONN);
        test_check_eq(SAY("SO_ERROR"), so_error(s), 0);
        test_check_eq(SAY("send"), E(send(s, "x", 1, MSG_NOSIGNAL)), EPIPE);
        getsockname(s, (void *) &now, &len);
        test_check_eq(SAY("its address"), now.sin_addr.s_addr, own.sin_addr.s_addr);
        if (way == 1)
            test_check_eq(SAY("its port"), now.sin_port, own.sin_port);
        if (way != 2 && way != 5) {
            struct pollfd p = {c, POLLIN | POLLRDHUP, 0};
            poll(&p, 1, 2000);
            // (One that had the end already hears of no reset on Linux, and does on Darwin.)
            if (way != 4)
                test_check_eq(SAY("the other end"), E(recv(c, buf, 8, MSG_DONTWAIT)), ECONNRESET);
            close(c);
        }

        test_check_eq(SAY("connect again"), E(connect(s, (void *) &at, sizeof(at))), 0);
        c = accept(listener, NULL, NULL);
        test_check_eq(SAY("write again"), write(s, "hi", 2), 2);
        test_check_eq(SAY("which arrives"), read(c, buf, 8), 2);
        epoll_wait(ep, &ev, 1, 0);
        test_check_eq(SAY("and back"), write(c, "yo", 2), 2);
        // (Being connected may be an event of its own, and come first.)
        int got = epoll_wait(ep, &ev, 1, 2000);
        if (got == 1 && ev.events == EPOLLOUT)
            got = epoll_wait(ep, &ev, 1, 2000);
        test_check_eq(SAY("an event for it"), got, 1);
        test_check_eq(SAY("to read"), ev.events, EPOLLIN | EPOLLOUT);
        if (way != 5) {
            int keep = 0, nodelay = 0;
            len = sizeof(keep);
            getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &keep, &len);
            getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nodelay, &len);
            test_check_eq(SAY("its options"), keep != 0 && nodelay != 0, 1);
            int reuse = -1;
            getsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, &len);
            test_check_eq(SAY("and none of ours"), reuse, 0);
        }
        close(s), close(c), close(ep);
    }

    // One that listened, with a connection nobody took.
    int s = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    char buf[8];
    int yes = 1;
    socklen_t len = sizeof(yes);
    test_check_eq("TCP listener: connect", E(connect(c, (void *) &at, sizeof(at))), 0);
    test_check_eq("TCP listener: let go", let_go(listener), 0);
    test_check_eq("TCP listener: it does not listen", getsockopt(listener, SOL_SOCKET, SO_ACCEPTCONN, &yes, &len) | yes, 0);
    test_check_eq("TCP listener: accept", E(accept(listener, NULL, NULL)), EINVAL);
    test_check_eq("TCP listener: SO_ERROR", so_error(listener), 0);
    struct pollfd p = {c, POLLIN, 0};
    poll(&p, 1, 2000);
    test_check_eq("TCP listener: who waited", E(recv(c, buf, 8, MSG_DONTWAIT)), ECONNRESET);
    test_check_eq("TCP listener: connect to it", E(connect(s, (void *) &at, sizeof(at))), ECONNREFUSED);
    close(c), close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    test_check_eq("TCP listener: listen again", E(listen(listener, 4)), 0);
    len = sizeof(at);       // (a port it was given may be another now)
    getsockname(listener, (void *) &at, &len);
    test_check_eq("TCP listener: and connect", E(connect(s, (void *) &at, sizeof(at))), 0);
    close(s), close(listener);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(20));
    udp();
    unix_sockets();
    tcp();
    tcp_again();
    return finish_suite("connect_unspec");
}
