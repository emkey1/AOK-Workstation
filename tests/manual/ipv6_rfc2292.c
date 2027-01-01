// ipv6_rfc2292.c -- an IPv6 datagram's hop count and packet information, asked for the
// older way.
//
// IPV6_2292HOPLIMIT and IPV6_2292PKTINFO are options of their own beside the newer
// IPV6_RECVHOPLIMIT and IPV6_RECVPKTINFO, and a message each asks for has the number of
// the way it was asked for; both may be on. AOK refused the older ones, so busybox's
// `ping -6` said "ttl=-1".
//
// Expectations measured on Linux 6.12 (x86-64, and -m32). Run again in a network
// namespace of its own where that is allowed.
#define _GNU_SOURCE
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test_common.h"

enum { OLD_INFO = 2, OLD_HOPS = 8, UNICAST_HOPS = 16, NEW_INFO = 49, INFO = 50, NEW_HOPS = 51, HOPS = 52 };

static const char *where;

static void ck(const char *what, const char *got, const char *want) {
    test_check(strcmp(got, want) == 0, "%s: %s: got \"%s\", want \"%s\"", where, what, got, want);
}

static int put(int s, int option, int value) {
    return setsockopt(s, IPPROTO_IPV6, option, &value, sizeof(value)) < 0 ? errno : 0;
}

// The messages of one datagram that is sent to `r` with a hop count of 9.
static const char *heard(int r) {
    static char out[256];
    struct sockaddr_in6 at;
    socklen_t len = sizeof(at);
    out[0] = '\0';
    getsockname(r, (struct sockaddr *) &at, &len);
    at.sin6_addr = in6addr_loopback;
    const int t = socket(AF_INET6, SOCK_DGRAM, 0);
    put(t, UNICAST_HOPS, 9);
    if (sendto(t, "hello", 5, 0, (struct sockaddr *) &at, sizeof(at)) != 5)
        snprintf(out, sizeof(out), "send: %s", strerror(errno));
    close(t);
    struct pollfd p = {.fd = r, .events = POLLIN};
    if (poll(&p, 1, 5000) != 1)
        return "nothing came";
    char buf[16];
    union { char room[256]; struct cmsghdr align; } control;
    struct iovec v = {buf, sizeof(buf)};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof(control)};
    if (recvmsg(r, &m, 0) != 5)
        return "not what was sent";
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c != NULL; c = CMSG_NXTHDR(&m, c)) {
        char one[64];
        int hops = 0;
        if (c->cmsg_len == CMSG_LEN(sizeof(hops))) {
            memcpy(&hops, CMSG_DATA(c), sizeof(hops));
            snprintf(one, sizeof(one), "%d=%d ", c->cmsg_type, hops);
        } else if (c->cmsg_len == CMSG_LEN(20)) {
            snprintf(one, sizeof(one), "%d=%s ", c->cmsg_type,
                    memcmp(CMSG_DATA(c), &in6addr_loopback, 16) == 0 ? "::1" : "?");
        } else {
            snprintf(one, sizeof(one), "%d(%d) ", c->cmsg_type, (int) (c->cmsg_len - CMSG_LEN(0)));
        }
        strncat(out, one, sizeof(out) - strlen(out) - 1);
    }
    return out;
}

// What the four say they are.
static const char *said(int r) {
    static char out[64];
    static const int options[] = {OLD_INFO, OLD_HOPS, NEW_INFO, NEW_HOPS};
    out[0] = '\0';
    for (int i = 0; i < 4; i++) {
        int v = -1;
        socklen_t len = sizeof(v);
        if (getsockopt(r, IPPROTO_IPV6, options[i], &v, &len) < 0)
            v = -errno;
        snprintf(out + strlen(out), sizeof(out) - strlen(out), "%d ", v);
    }
    return out;
}

static void all(void) {
    const int r = socket(AF_INET6, SOCK_DGRAM, 0);
    const struct sockaddr_in6 at = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    if (r < 0 || bind(r, (const struct sockaddr *) &at, sizeof(at)) < 0) {
        ck("a socket", strerror(errno), "");
        return;
    }
    ck("none", said(r), "0 0 0 0 ");
    ck("none, heard", heard(r), "");
    static const struct { int option, value; const char *said, *heard; } steps[] = {
        {OLD_HOPS, 1, "0 1 0 0 ", "8=9 "},
        {NEW_HOPS, 1, "0 1 0 1 ", "52=9 8=9 "},
        {NEW_HOPS, 0, "0 1 0 0 ", "8=9 "},
        {NEW_HOPS, 1, "0 1 0 1 ", "52=9 8=9 "},
        {OLD_HOPS, 0, "0 0 0 1 ", "52=9 "},
        {OLD_INFO, 1, "1 0 0 1 ", "52=9 2=::1 "},
        {NEW_INFO, 1, "1 0 1 1 ", "50=::1 52=9 2=::1 "},
        {OLD_HOPS, 7, "1 1 1 1 ", "50=::1 52=9 2=::1 8=9 "},
        {NEW_INFO, 0, "1 1 0 1 ", "52=9 2=::1 8=9 "},
        {NEW_HOPS, 0, "1 1 0 0 ", "2=::1 8=9 "},
        {OLD_HOPS, 0, "1 0 0 0 ", "2=::1 "},
        {OLD_INFO, 0, "0 0 0 0 ", ""},
        {NEW_HOPS, 1, "0 0 0 1 ", "52=9 "},
    };
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        char what[48];
        snprintf(what, sizeof(what), "step %zu, %d to %d", i + 1, steps[i].option, steps[i].value);
        const int err = put(r, steps[i].option, steps[i].value);
        ck(what, err != 0 ? strerror(err) : "", "");
        ck(what, said(r), steps[i].said);
        ck(what, heard(r), steps[i].heard);
    }
    close(r);

    const int four = socket(AF_INET, SOCK_DGRAM, 0);
    ck("on an IPv4 socket", strerror(put(four, OLD_HOPS, 1)), strerror(ENOPROTOOPT));
    close(four);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    where = "the machine's";
    all();
    if (unshare(CLONE_NEWNET) == 0) {
        struct ifreq ifr = {.ifr_name = "lo", .ifr_flags = IFF_UP};
        const int s = socket(AF_INET, SOCK_DGRAM, 0);
        ioctl(s, SIOCSIFFLAGS, &ifr);
        close(s);
        where = "private";
        all();
    } else {
        printf("SKIP: a private network needs root\n");
    }
    return finish_suite("ipv6_rfc2292");
}
