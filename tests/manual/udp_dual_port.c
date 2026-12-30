// A UDP socket that takes IPv4 as well as IPv6 and asks for any port is given one
// that no IPv4 socket has.
//
// Darwin looks only at the IPv6 sockets then, and gave it a port that an IPv4
// socket had already; what came for it by IPv4 went to that one. tcp_ends waited
// for its datagram for ever, once in some hundred runs beside others. Linux never
// gives the port of the one to the other, by bind() or by a first send.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include "test_common.h"

#define HELD 600
#define TRIES 600

static unsigned char taken[65536];

static int port_of(int fd) {
    struct sockaddr_storage a;
    socklen_t len = sizeof(a);
    if (getsockname(fd, (struct sockaddr *) &a, &len) < 0)
        return -1;
    return ntohs(((struct sockaddr_in *) &a)->sin_port);   // where IPv6 has it too
}

static int dual(void) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0), off = 0;
    if (fd >= 0)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    return fd;
}

static int by_bind(int fd) {
    struct sockaddr_in6 any = {.sin6_family = AF_INET6};
    return bind(fd, (struct sockaddr *) &any, sizeof(any));
}

static int by_send(int fd) {
    struct sockaddr_in6 to = {.sin6_family = AF_INET6, .sin6_port = htons(9)};
    to.sin6_addr = in6addr_loopback;    // (to an IPv4 address it went well)
    return sendto(fd, "x", 1, 0, (struct sockaddr *) &to, sizeof(to)) == 1 ? 0 : -1;
}

static void try(const char *how, int (*get)(int), int from) {
    int shared = 0, lost = 0, failed = 0;
    for (int i = 0; i < TRIES; i++) {
        int fd = dual(), port;
        if (fd < 0 || get(fd) < 0 || (port = port_of(fd)) <= 0) {
            if (failed++ == 0)
                printf("%s: %s\n", how, strerror(errno));
            close(fd);
            continue;
        }
        shared += taken[port];
        if (taken[port] || i % 50 == 0) {
            struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
            struct pollfd p = {fd, POLLIN, 0};
            char c;
            sendto(from, "y", 1, 0, (struct sockaddr *) &to, sizeof(to));
            // The one that was sent to port 9 can come back as an error first.
            int got = 0;
            for (int tries = 0; tries < 5 && !got && poll(&p, 1, 1000) > 0; tries++)
                got = recv(fd, &c, 1, MSG_DONTWAIT) == 1 && c == 'y';
            lost += !got;
        }
        close(fd);
    }
    if (shared || lost || failed) {
        printf("FAIL: %s: of %d, %d had an IPv4 socket's port, %d heard nothing, %d failed\n", how, TRIES, shared, lost, failed);
        failures_total++;
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    int from = socket(AF_INET, SOCK_DGRAM, 0), probe = dual(), n = 0;
    if (probe < 0 || by_bind(probe) < 0) {
        printf("udp_dual_port: SKIP (no IPv6)\n");
        return 0;
    }
    close(probe);
    struct rlimit files;
    if (getrlimit(RLIMIT_NOFILE, &files) == 0 && files.rlim_cur < HELD + 50) {
        files.rlim_cur = files.rlim_max < HELD + 50 ? files.rlim_max : HELD + 50;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    for (; n < HELD; n++) {
        struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(n % 2 ? INADDR_LOOPBACK : INADDR_ANY)};
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0 || bind(fd, (struct sockaddr *) &at, sizeof(at)) < 0)
            break;
        taken[port_of(fd)] = 1;
    }
    test_check(n == HELD, "%d IPv4 sockets of %d", n, HELD);
    try("bind", by_bind, from);
    try("a first send", by_send, from);
    return finish_suite("udp_dual_port");
}
