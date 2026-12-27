// connect() and sends to an address there is no route to say ENETUNREACH.
//
// Darwin says EHOSTUNREACH, and AOK passed it on. Void's xbps goes on to a
// server's IPv4 address after ENETUNREACH and gives up after anything else, so
// with no IPv6 it could not download a package.
//
// 2001:db8::/32 and 203.0.113.0/24 are for documentation. Where the machine has
// a default route the first packet just leaves, and there is nothing to check:
// that family is reported as not checked. Same answers on Linux 6.18.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test_common.h"

static int unrouted;

static void expect(const char *family, const char *what, int ret, int err) {
    if (ret >= 0 || err == EINPROGRESS)
        return;
    // A kernel or a container without the family at all.
    if (err == EADDRNOTAVAIL || err == EACCES || err == EPERM)
        return;
    unrouted++;
    test_check(err == ENETUNREACH, "%s %s: errno %d (%s), expected ENETUNREACH", family, what, err, strerror(err));
}

static void check(const char *family, int domain, const struct sockaddr *to, socklen_t len) {
    int before = unrouted;
    for (int blocking = 0; blocking < 2; blocking++) {
        // The blocking one only where the first said there is no route: it
        // would wait for an answer that never comes.
        if (blocking && unrouted == before)
            break;
        int fd = socket(domain, SOCK_STREAM | (blocking ? 0 : SOCK_NONBLOCK), 0);
        if (fd < 0) {
            printf("sock_no_route: no %s sockets here\n", family);
            return;
        }
        int ret = connect(fd, to, len);
        expect(family, blocking ? "blocking TCP connect" : "TCP connect", ret, errno);
        close(fd);
    }

    int fd = socket(domain, SOCK_DGRAM, 0);
    int ret = connect(fd, to, len);
    expect(family, "UDP connect", ret, errno);
    close(fd);

    fd = socket(domain, SOCK_DGRAM, 0);
    ret = (int) sendto(fd, "x", 1, 0, to, len);
    expect(family, "sendto", ret, errno);
    struct iovec iov = {.iov_base = "x", .iov_len = 1};
    struct msghdr msg = {.msg_name = (void *) to, .msg_namelen = len, .msg_iov = &iov, .msg_iovlen = 1};
    ret = (int) sendmsg(fd, &msg, 0);
    expect(family, "sendmsg", ret, errno);
    struct mmsghdr one = {.msg_hdr = msg};
    ret = sendmmsg(fd, &one, 1, 0);
    expect(family, "sendmmsg", ret, errno);
    close(fd);

    int seen = unrouted - before;
    if (seen == 0)
        printf("sock_no_route: %s not checked, this machine has a route\n", family);
    else
        test_check(seen == 6, "%s: %d of 6 calls found no route", family, seen);
}

int main(int argc, char **argv) {
    test_verbose = argc > 1 && strcmp(argv[1], "-v") == 0;
    struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_port = htons(443)};
    inet_pton(AF_INET6, "2001:db8::1", &six.sin6_addr);
    check("IPv6", AF_INET6, (struct sockaddr *) &six, sizeof(six));
    struct sockaddr_in four = {.sin_family = AF_INET, .sin_port = htons(443)};
    inet_pton(AF_INET, "203.0.113.9", &four.sin_addr);
    check("IPv4", AF_INET, (struct sockaddr *) &four, sizeof(four));
    return finish_suite("sock_no_route");
}
