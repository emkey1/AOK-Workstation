// netlink_rcvbuf_bound.c -- a netlink socket's receive queue holds what
// SO_RCVBUF allows and no more. A program that sends requests and does not
// read the replies is not refused: each send succeeds, the replies queue
// until the buffer is full, the rest are dropped, and the next receive says
// so once with ENOBUFS before handing over what was kept. After that the
// socket works as before. NETLINK_NO_ENOBUFS keeps the limit and drops the
// telling. Measured on Linux 6.12, where 20000 unread RTM_GETLINK replies
// leave 92 queued.
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "test_common.h"

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static int ask_link(int s, unsigned seq) {
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } req = {
        .h = {.nlmsg_len = sizeof(req), .nlmsg_type = RTM_GETLINK,
              .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = seq},
        .i = {.ifi_family = AF_UNSPEC, .ifi_index = 1},
    };
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    return (int) sendto(s, &req, sizeof(req), 0, (struct sockaddr *) &kernel, sizeof(kernel));
}

// Send `n` requests without reading, then read until there is nothing left.
#ifndef NETLINK_NO_ENOBUFS
#define NETLINK_NO_ENOBUFS 5
#endif

static void flood(const char *what, int rcvbuf_asked, int n, int quiet) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    struct sockaddr_nl me = {.nl_family = AF_NETLINK};
    if (s < 0 || bind(s, (struct sockaddr *) &me, sizeof(me)) < 0) {
        bad("%s: netlink socket: %s", what, strerror(errno));
        return;
    }
    if (rcvbuf_asked > 0 && setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf_asked, sizeof(rcvbuf_asked)) < 0)
        bad("%s: SO_RCVBUF: %s", what, strerror(errno));
    int rcvbuf = 0;
    socklen_t len = sizeof(rcvbuf);
    getsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &len);
    if (quiet) {
        int on = 1, got = 0;
        len = sizeof(got);
        if (setsockopt(s, SOL_NETLINK, NETLINK_NO_ENOBUFS, &on, sizeof(on)) < 0 ||
                getsockopt(s, SOL_NETLINK, NETLINK_NO_ENOBUFS, &got, &len) < 0 || got != 1)
            bad("%s: NETLINK_NO_ENOBUFS: %s, reads back %d", what, strerror(errno), got);
    }

    int sent = 0, send_errno = 0;
    for (int i = 0; i < n; i++) {
        if (ask_link(s, 1000 + i) < 0) {
            send_errno = errno;
            break;
        }
        sent++;
    }
    if (sent != n)
        bad("%s: request %d of %d was refused: %s", what, sent + 1, n, strerror(send_errno));

    static char buf[65536];
    long long bytes = 0;
    int datagrams = 0, links = 0, overruns = 0, first_overrun_at = -1, other = 0;
    for (int reads = 0; reads < 4 * n; reads++) {
        ssize_t r = recv(s, buf, sizeof(buf), MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EAGAIN)
                break;
            if (errno == ENOBUFS) {
                if (overruns++ == 0)
                    first_overrun_at = datagrams;
                continue;
            }
            bad("%s: recv: %s", what, strerror(errno));
            break;
        }
        datagrams++;
        bytes += r;
        struct nlmsghdr *h = (struct nlmsghdr *) buf;
        if (h->nlmsg_type == RTM_NEWLINK)
            links++;
        else
            other++;
    }
    test_logf("%s: SO_RCVBUF %d, sent %d, kept %d datagrams (%d links, %d other) %lld bytes, "
            "ENOBUFS %d time(s), first before datagram %d\n",
            what, rcvbuf, sent, datagrams, links, other, bytes, overruns, first_overrun_at);
    if (links == 0)
        bad("%s: no reply was kept", what);
    if (datagrams >= n)
        bad("%s: all %d replies were kept (%lld bytes) in a receive buffer of %d", what, datagrams, bytes, rcvbuf);
    if (bytes > 2LL * rcvbuf)
        bad("%s: %lld bytes of replies were kept in a receive buffer of %d", what, bytes, rcvbuf);
    if (quiet && overruns != 0)
        bad("%s: ENOBUFS reported %d time(s) with NETLINK_NO_ENOBUFS set", what, overruns);
    if (!quiet && (overruns != 1 || first_overrun_at != 0))
        bad("%s: ENOBUFS reported %d time(s), first before datagram %d; want once, before any",
                what, overruns, first_overrun_at);

    // and the socket is none the worse
    if (ask_link(s, 7) < 0) {
        bad("%s: a request after the flood: %s", what, strerror(errno));
    } else {
        ssize_t r = recv(s, buf, sizeof(buf), MSG_DONTWAIT);
        struct nlmsghdr *h = (struct nlmsghdr *) buf;
        if (r < (ssize_t) sizeof(*h) || h->nlmsg_type != RTM_NEWLINK || h->nlmsg_seq != 7)
            bad("%s: the reply after the flood: %zd bytes errno %d type %d seq %u", what, r,
                    r < 0 ? errno : 0, r > 0 ? h->nlmsg_type : 0, r > 0 ? h->nlmsg_seq : 0);
    }
    close(s);
}

// What SO_RCVBUF may be set to: twice what was asked, no more than twice
// rmem_max without privilege, and never less than the floor.
static void buffer_sizes(void) {
    long rmem_max = 212992;
    FILE *f = fopen("/proc/sys/net/core/rmem_max", "r");
    if (f != NULL) {
        if (fscanf(f, "%ld", &rmem_max) != 1)
            rmem_max = 212992;
        fclose(f);
    }
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (s < 0) {
        bad("netlink socket: %s", strerror(errno));
        return;
    }
    static const struct { int ask; int floor; } cases[] = {{64 << 20, 0}, {0, 1}, {30000, 0}};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int ask = cases[i].ask, got = -1;
        socklen_t len = sizeof(got);
        if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &ask, sizeof(ask)) < 0 ||
                getsockopt(s, SOL_SOCKET, SO_RCVBUF, &got, &len) < 0) {
            bad("SO_RCVBUF %d: %s", ask, strerror(errno));
            continue;
        }
        long want = ask > rmem_max ? 2 * rmem_max : 2L * ask;
        test_logf("SO_RCVBUF asked %d, reads back %d (rmem_max %ld)\n", ask, got, rmem_max);
        if (cases[i].floor ? got != 2304 : got != want)
            bad("SO_RCVBUF asked %d: reads back %d, want %ld", ask, got, cases[i].floor ? 2304L : want);
    }
    close(s);
}

// A dump is longer than the smallest buffer and arrives whole all the same.
static void dump_through_small_buffer(void) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    int zero = 0;
    if (s < 0 || setsockopt(s, SOL_SOCKET, SO_RCVBUF, &zero, sizeof(zero)) < 0) {
        bad("dump: netlink socket: %s", strerror(errno));
        return;
    }
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } req = {
        .h = {.nlmsg_len = sizeof(req), .nlmsg_type = RTM_GETLINK,
              .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 42},
        .i = {.ifi_family = AF_UNSPEC},
    };
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(s, &req, sizeof(req), 0, (struct sockaddr *) &kernel, sizeof(kernel)) < 0) {
        bad("dump: send: %s", strerror(errno));
        close(s);
        return;
    }
    static char buf[65536];
    int links = 0, done = 0;
    for (int reads = 0; reads < 1000 && !done; reads++) {
        ssize_t r = recv(s, buf, sizeof(buf), MSG_DONTWAIT);
        if (r < 0) {
            bad("dump: recv after %d links: %s", links, strerror(errno));
            break;
        }
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK(h, (size_t) r); h = NLMSG_NEXT(h, r)) {
            if (h->nlmsg_type == NLMSG_DONE)
                done = 1;
            else if (h->nlmsg_type == RTM_NEWLINK)
                links++;
        }
    }
    test_logf("dump through a 2304-byte buffer: %d links, done %d\n", links, done);
    if (!done || links == 0)
        bad("dump through the smallest buffer: %d links, end %sseen", links, done ? "" : "not ");
    close(s);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    flood("default buffer", 0, 20000, 0);
    flood("small buffer", 4096, 2000, 0);
    flood("NETLINK_NO_ENOBUFS", 0, 20000, 1);
    buffer_sizes();
    dump_through_small_buffer();
    return finish_suite("netlink_rcvbuf_bound");
}
