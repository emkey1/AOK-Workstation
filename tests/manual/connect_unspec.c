// connect(2) with AF_UNSPEC: a socket lets go of its peer. getaddrinfo and
// resolvers connect one datagram socket to one address after another this way.
//
// AOK refused the address family, EINVAL, whatever the socket. Written against
// Linux 6.18.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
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

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(20));
    udp();
    unix_sockets();
    tcp();
    return finish_suite("connect_unspec");
}
