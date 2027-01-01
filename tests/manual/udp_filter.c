// A socket filter (SO_ATTACH_FILTER) on a UDP socket: what n-dhcp4 puts on the one
// it hears a DHCP server with, and what a program uses to have only the datagrams it
// wants. The program sees the datagram from its UDP header on, its IP header by a
// load from SKF_NET_OFF, and says how much of it is kept.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <net/if.h>
#include <unistd.h>

#ifndef SO_LOCK_FILTER
#define SO_LOCK_FILTER 44
#endif
#ifndef SO_GET_FILTER
#define SO_GET_FILTER SO_ATTACH_FILTER
#endif

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static int attach(int s, struct sock_filter *ops, size_t count) {
    struct sock_fprog prog = {.len = (unsigned short) count, .filter = ops};
    return setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0 ? -errno : 0;
}
static int readable(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms);
}
static int next(int s, char *buf, size_t size, int flags) {
    ssize_t n = recv(s, buf, size - 1, MSG_DONTWAIT | flags);
    buf[n > 0 ? n : 0] = '\0';
    return n < 0 ? -errno : (int) n;
}

static void family(int v6) {
    union { struct sockaddr sa; struct sockaddr_in in; struct sockaddr_in6 in6; } to, from;
    socklen_t len = v6 ? sizeof(to.in6) : sizeof(to.in);
    memset(&to, 0, sizeof(to));
    to.sa.sa_family = v6 ? AF_INET6 : AF_INET;
    if (v6)
        to.in6.sin6_addr = in6addr_loopback;
    else
        to.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    from = to;
    int s = socket(to.sa.sa_family, SOCK_DGRAM, 0), c = socket(to.sa.sa_family, SOCK_DGRAM, 0);
    int d = socket(to.sa.sa_family, SOCK_DGRAM, 0);
    if (bind(s, &to.sa, len) < 0 || bind(c, &from.sa, len) < 0) {
        printf("no IPv%d here (%s)\n", v6 ? 6 : 4, strerror(errno));
        close(s), close(c), close(d);
        return;
    }
    getsockname(s, &to.sa, &len);
    getsockname(c, &from.sa, &len);
    const unsigned to_port = ntohs(v6 ? to.in6.sin6_port : to.in.sin_port);
    const unsigned from_port = ntohs(v6 ? from.in6.sin6_port : from.in.sin_port);
    printf("-- IPv%d\n", v6 ? 6 : 4);
    char buf[256];
#define SEND(fd, text) CHECK(sendto(fd, text, strlen(text), 0, &to.sa, len) == (ssize_t) strlen(text), "sent \"%s\"", text)

    // Payloads that start with 'y'.
    struct sock_filter first[] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 8), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 'y', 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffff), BPF_STMT(BPF_RET | BPF_K, 0),
    };
    CHECK(attach(s, first, COUNT(first)) == 0, "a program is taken");
    SEND(c, "no");
    CHECK(readable(s, 50) == 0, "one it refuses does not wake a poll");
    SEND(c, "no again"); SEND(c, "yes"); SEND(c, "nor this"); SEND(c, "yes, too");
    CHECK(readable(s, 1000) == 1, "one it takes does");
    CHECK(next(s, buf, sizeof(buf), MSG_PEEK) == 3 && strcmp(buf, "yes") == 0, "a peek has it (%s)", buf);
    CHECK(next(s, buf, sizeof(buf), 0) == 3 && strcmp(buf, "yes") == 0, "the first received (%s)", buf);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN}, got;
    epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev);
    CHECK(epoll_wait(ep, &got, 1, 1000) == 1, "epoll says there is more");
    memset(buf, 0, sizeof(buf));
    CHECK(read(s, buf, sizeof(buf)) == 8 && strcmp(buf, "yes, too") == 0, "read() has the next (%s)", buf);
    CHECK(next(s, buf, sizeof(buf), 0) == -EAGAIN, "and that was all");
    CHECK(epoll_wait(ep, &got, 1, 0) == 0, "epoll too");
    SEND(c, "never");
    CHECK(epoll_wait(ep, &got, 1, 50) == 0, "nor does one refused wake it");
    close(ep);

    // The ports and the length in the UDP header, and the length of it all.
    struct sock_filter head[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, from_port, 0, 7),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, to_port, 0, 5),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 8 + 5, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 8 + 5, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffffffff), BPF_STMT(BPF_RET | BPF_K, 0),
    };
    CHECK(attach(s, head, COUNT(head)) == 0, "another takes its place");
    SEND(d, "other"); SEND(c, "longer"); SEND(c, "right");
    CHECK(readable(s, 1000) == 1 && next(s, buf, sizeof(buf), 0) == 5 && strcmp(buf, "right") == 0, "by its ports and length (%s)", buf);
    CHECK(next(s, buf, sizeof(buf), 0) == -EAGAIN, "no other");

    // The IP header: the protocol, and the last of the sender's address.
    struct sock_filter ip[] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (unsigned) SKF_NET_OFF + (v6 ? 6 : 9)), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 5),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (unsigned) SKF_NET_OFF + (v6 ? 23 : 15)), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 3),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, (unsigned) SKF_AD_OFF + SKF_AD_PROTOCOL), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, v6 ? 0x86dd : 0x0800, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 8 + 4), BPF_STMT(BPF_RET | BPF_K, 0),
    };
    CHECK(attach(s, ip, COUNT(ip)) == 0, "one that looks at the IP header");
    SEND(c, "cut short");
    CHECK(readable(s, 1000) == 1, "lets it in");
    CHECK(next(s, buf, sizeof(buf), MSG_TRUNC) == 4 && strcmp(buf, "cut ") == 0, "as far as it said (\"%s\")", buf);

    struct sock_filter back[16];
    len = COUNT(back);
    CHECK(getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &len) == 0 && len == COUNT(ip) && memcmp(back, ip, sizeof(ip)) == 0,
            "SO_GET_FILTER gives it back (%u)", (unsigned) len);
    len = 0;
    CHECK(getsockopt(s, SOL_SOCKET, SO_GET_FILTER, NULL, &len) == 0 && len == COUNT(ip), "or how long it is (%u)", (unsigned) len);
    len = 2;
    CHECK(getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &len) < 0 && errno == EINVAL, "not into less (%s)", strerror(errno));
    len = v6 ? sizeof(to.in6) : sizeof(to.in);

    struct sock_filter bad[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0)};
    CHECK(attach(s, bad, 1) == -EINVAL, "one that does not return is not taken");
    int one = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &one, sizeof(one)) == 0, "taken off");
    SEND(c, "anything");
    CHECK(readable(s, 1000) == 1 && next(s, buf, sizeof(buf), 0) == 8, "all comes in again");
    CHECK(setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &one, sizeof(one)) < 0 && errno == ENOENT, "none to take off (%s)", strerror(errno));

    struct sock_filter none[] = {BPF_STMT(BPF_RET | BPF_K, 0)};
    CHECK(attach(s, none, 1) == 0, "one that lets nothing in");
    SEND(c, "lost");
    CHECK(readable(s, 50) == 0, "nothing is");
    CHECK(setsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &one, sizeof(one)) == 0, "locked");
    CHECK(setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &one, sizeof(one)) < 0 && errno == EPERM, "it stays (%s)", strerror(errno));
    CHECK(attach(s, first, COUNT(first)) == -EPERM, "and no other comes");
    close(s), close(c), close(d);
}

int main(void) {
    family(0);
    family(1);
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0 || unshare(CLONE_NEWNET) == 0) {
        struct ifreq ifr = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        printf("-- in a network of its own%s\n", ioctl(s, SIOCSIFFLAGS, &ifr) < 0 ? " (lo is down)" : "");
        close(s);
        family(0);
        family(1);
    }
    printf("udp_filter: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
