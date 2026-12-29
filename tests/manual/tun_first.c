// A tun in the network namespace a program was started in, where AOK's sockets are
// the host's own: a VPN's program as Tailscale is one. Sockets bound to the tun's
// address, servers on every address, datagrams each way and what they say of
// themselves, pings, a connection from this machine to its own address by it, and
// the rules and tables that say what goes by it.
//
// The far end is played by hand, as in tun_tcp.c. Every answer is Linux 6.12's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if.h>
#include <linux/if_addr.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_MARK
#define SO_MARK 36
#endif
#define MARK 0x5a000
#define TABLE 5252

static int bad, tun, v6, ifindex;
static const char *part = "";
#define NAME "tun_first"
#define CHECK(what, got, want) do { \
    long g_ = (long) (got), w_ = (long) (want); \
    if (g_ != w_) { bad++; printf("%s: %s%s: %s: got %ld (%#lx), want %ld (%#lx)\n", NAME, part, v6 ? " (IPv6)" : "", what, g_, g_, w_, w_); } \
} while (0)
#define ERR(call) ((call) < 0 ? -errno : 0)

static uint8_t in[70000], out[70000];
static uint8_t here[16], far[16], beyond[16];

static uint32_t sum(const uint8_t *p, int n, uint32_t s) {
    for (int i = 0; i < n; i++)
        s += i & 1 ? p[i] : (uint32_t) p[i] << 8;
    return s;
}
static uint16_t fold(uint32_t s) {
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t) ~s;
}
static void put16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }
static int al(void) { return v6 ? 16 : 4; }

// The next packet of protocol `proto` that goes out: the length of what follows the
// IP header, which is left in *data, or -1.
static int hear(int proto, uint8_t **data, int ms) {
    struct pollfd p = {.fd = tun, .events = POLLIN};
    while (poll(&p, 1, ms) > 0) {
        int n = read(tun, in, sizeof(in));
        if (n < 20 || (in[0] >> 4 == 6) != v6)
            continue;
        int h = v6 ? 40 : (in[0] & 15) * 4;
        if ((v6 ? in[6] : in[9]) != proto)
            continue;
        *data = in + h;
        return n - h;
    }
    return -1;
}
static const uint8_t *heard_src(void) { return in + (v6 ? 8 : 12); }
static const uint8_t *heard_dst(void) { return heard_src() + al(); }

static void send_ip(const uint8_t *from, int proto, int len) {   // the payload is in place
    int h = v6 ? 40 : 20;
    memset(out, 0, h);
    if (v6) {
        out[0] = 0x60;
        put16(out + 4, len);
        out[6] = proto;
        out[7] = 57;
        memcpy(out + 8, from, 16);
        memcpy(out + 24, here, 16);
    } else {
        out[0] = 0x45;
        put16(out + 2, h + len);
        out[8] = 57;
        out[9] = proto;
        memcpy(out + 12, from, 4);
        memcpy(out + 16, here, 4);
        put16(out + 10, fold(sum(out, h, 0)));
    }
    if (write(tun, out, h + len) != h + len)
        printf("%s: write of a packet: %s\n", NAME, strerror(errno)), bad++;
}
static uint8_t *room(void) { return out + (v6 ? 40 : 20); }
static void say_udp(const uint8_t *from, unsigned sport, unsigned dport, const char *text) {
    uint8_t *u = room();
    int n = (int) strlen(text);
    put16(u, sport); put16(u + 2, dport); put16(u + 4, 8 + n); put16(u + 6, 0);
    memcpy(u + 8, text, n);
    put16(u + 6, fold(sum(u, 8 + n, sum(from, al(), sum(here, al(), 0)) + 17 + 8 + n)));
    send_ip(from, 17, 8 + n);
}
static void unreachable(void) {
    uint8_t *t = room();
    int n = (v6 ? 40 : 20) + 8;
    memset(t, 0, 8);
    t[0] = v6 ? 1 : 3;
    t[1] = v6 ? 4 : 3;
    memcpy(t + 8, in, n);
    put16(t + 2, fold(sum(t, 8 + n, v6 ? sum(far, 16, sum(here, 16, 0)) + 58 + 8 + n : 0)));
    send_ip(far, v6 ? 58 : 1, 8 + n);
}

static socklen_t name(struct sockaddr_storage *a, const uint8_t *addr, int port) {
    memset(a, 0, sizeof(*a));
    if (v6) {
        struct sockaddr_in6 *s = (void *) a;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(port);
        if (addr) memcpy(&s->sin6_addr, addr, 16);
        return sizeof(*s);
    }
    struct sockaddr_in *s = (void *) a;
    s->sin_family = AF_INET;
    s->sin_port = htons(port);
    if (addr) memcpy(&s->sin_addr, addr, 4);
    return sizeof(*s);
}
static int port_of(struct sockaddr_storage *a) { return ntohs(((struct sockaddr_in *) a)->sin_port); }
static int is(struct sockaddr_storage *a, const uint8_t *addr) {
    return v6 ? memcmp(&((struct sockaddr_in6 *) a)->sin6_addr, addr, 16) == 0 : memcmp(&((struct sockaddr_in *) a)->sin_addr, addr, 4) == 0;
}
static int sock(int type) { return socket(v6 ? AF_INET6 : AF_INET, type, 0); }
static int bind_to(int s, const uint8_t *addr, int port) {
    struct sockaddr_storage a;
    socklen_t l = name(&a, addr, port);
    return ERR(bind(s, (void *) &a, l));
}
static int dial(int s, const uint8_t *addr, int port) {
    struct sockaddr_storage a;
    socklen_t l = name(&a, addr, port);
    return ERR(connect(s, (void *) &a, l));
}
static long send_to(int s, const uint8_t *addr, int port, const char *text) {
    struct sockaddr_storage a;
    socklen_t l = name(&a, addr, port);
    long n = sendto(s, text, strlen(text), 0, (void *) &a, l);
    return n < 0 ? -errno : n;
}
static int own_name(int s, struct sockaddr_storage *a) {
    socklen_t l = sizeof(*a);
    return ERR(getsockname(s, (void *) a, &l));
}
static int events(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN | POLLOUT};
    poll(&p, 1, ms);
    return p.revents;
}
static int readable(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms) > 0 ? p.revents : 0;
}

// ---- rtnetlink ------------------------------------------------------------------------

struct req { struct nlmsghdr h; char body[400]; };
static void attr(struct req *r, int type, const void *data, int len) {
    struct rtattr *a = (void *) ((char *) r + NLMSG_ALIGN(r->h.nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), data, len);
    r->h.nlmsg_len = NLMSG_ALIGN(r->h.nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static void attr32(struct req *r, int type, uint32_t v) { attr(r, type, &v, 4); }
static void *start(struct req *r, int type, int flags, int size) {
    memset(r, 0, sizeof(*r));
    r->h.nlmsg_type = type;
    r->h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    r->h.nlmsg_len = NLMSG_LENGTH(size);
    return r->body;
}
// What it is answered: an error or 0; *back, a message that came before that.
static int ask(struct req *r, struct req *back) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), err = -1000;
    send(s, r, r->h.nlmsg_len, 0);
    char buf[8192];
    while (err == -1000) {
        int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        for (struct nlmsghdr *h = (void *) buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_ERROR)
                err = *(int *) NLMSG_DATA(h);
            else if (back && h->nlmsg_len <= sizeof(*back))
                memcpy(back, h, h->nlmsg_len);
            if (back && h->nlmsg_type != NLMSG_ERROR) err = err == -1000 ? 0 : err;
        }
    }
    close(s);
    return err;
}
static int family(void) { return v6 ? AF_INET6 : AF_INET; }
static int address(const uint8_t *a, int bits) {
    struct req r;
    struct ifaddrmsg *m = start(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(*m));
    *m = (struct ifaddrmsg) {.ifa_family = family(), .ifa_prefixlen = bits, .ifa_index = ifindex, .ifa_flags = v6 ? IFA_F_NODAD : 0};
    attr(&r, IFA_LOCAL, a, al());
    attr(&r, IFA_ADDRESS, a, al());
    return ask(&r, NULL);
}
static int route(int type, const uint8_t *dst, int bits, unsigned table, int scope) {
    const int kind = RTN_UNICAST;
    struct req r;
    struct rtmsg *m = start(&r, type, type == RTM_NEWROUTE ? NLM_F_CREATE | NLM_F_EXCL : 0, sizeof(*m));
    *m = (struct rtmsg) {.rtm_family = family(), .rtm_dst_len = bits, .rtm_table = RT_TABLE_UNSPEC, .rtm_type = kind,
        .rtm_protocol = RTPROT_STATIC, .rtm_scope = v6 ? 0 : scope};
    attr(&r, RTA_DST, dst, al());
    attr32(&r, RTA_TABLE, table);
    attr32(&r, RTA_OIF, ifindex);
    return ask(&r, NULL);
}
static int rule(int type, unsigned priority, unsigned mark, unsigned table, int action) {
    struct req r;
    struct fib_rule_hdr *m = start(&r, type, type == RTM_NEWRULE ? NLM_F_CREATE | NLM_F_EXCL : 0, sizeof(*m));
    *m = (struct fib_rule_hdr) {.family = family(), .table = RT_TABLE_UNSPEC, .action = action};
    attr32(&r, FRA_PRIORITY, priority);
    if (mark) {
        attr32(&r, FRA_FWMARK, mark);
        attr32(&r, FRA_FWMASK, 0xff000);
    }
    if (table)
        attr32(&r, FRA_TABLE, table);
    return ask(&r, NULL);
}
// The link `dst` is reached by, for a mark; or an error.
static int way(const uint8_t *dst, unsigned mark) {
    struct req r, back;
    struct rtmsg *m = start(&r, RTM_GETROUTE, 0, sizeof(*m));
    *m = (struct rtmsg) {.rtm_family = family(), .rtm_dst_len = al() * 8};
    attr(&r, RTA_DST, dst, al());
    if (mark)
        attr32(&r, RTA_MARK, mark);
    memset(&back, 0, sizeof(back));
    int err = ask(&r, &back);
    if (err < 0)
        return err;
    int n = back.h.nlmsg_len - NLMSG_LENGTH(sizeof(*m));
    for (struct rtattr *a = RTM_RTA((struct rtmsg *) back.body); RTA_OK(a, n); a = RTA_NEXT(a, n))
        if (a->rta_type == RTA_OIF)
            return *(int *) RTA_DATA(a);
    return 0;
}

// ---- tests ------------------------------------------------------------------------------

static long result;
static void *receiver(void *arg) {
    char b[100];
    long n = recv(*(int *) arg, b, sizeof(b), 0);
    result = n < 0 ? -errno : n;
    return NULL;
}
static void *replier(void *UNUSED) {
    uint8_t *d;
    (void) UNUSED;
    if (hear(17, &d, 2000) > 0) {
        usleep(100000);
        unreachable();
    }
    return NULL;
}

static void datagrams(void) {
    struct sockaddr_storage a;
    socklen_t l;
    char b[2000];
    uint8_t *d;
    int n;

    part = "a server on every address";
    int s = sock(SOCK_DGRAM), on = 1;
    CHECK("bind", bind_to(s, NULL, 0), 0);
    own_name(s, &a);
    int port = port_of(&a);
    setsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_RECVPKTINFO : IP_PKTINFO, &on, sizeof(on));
    say_udp(far, 4000, port, "question");
    CHECK("poll", readable(s, 2000), POLLIN);
    union { char buf[200]; struct cmsghdr align; } c;
    struct iovec iov = {b, sizeof(b)};
    struct msghdr m = {.msg_name = &a, .msg_namelen = sizeof(a), .msg_iov = &iov, .msg_iovlen = 1, .msg_control = c.buf, .msg_controllen = sizeof(c.buf)};
    CHECK("recvmsg", recvmsg(s, &m, MSG_DONTWAIT), 8);
    CHECK("whom it is from", is(&a, far) && port_of(&a) == 4000, 1);
    int index = 0, to_us = 0;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo *i = (void *) CMSG_DATA(h);
            index = i->ipi_ifindex;
            to_us = memcmp(&i->ipi_addr, here, 4) == 0 && memcmp(&i->ipi_spec_dst, here, 4) == 0;
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO) {
            struct in6_pktinfo *i = (void *) CMSG_DATA(h);
            index = i->ipi6_ifindex;
            to_us = memcmp(&i->ipi6_addr, here, 16) == 0;
        }
    }
    CHECK("by which link", index, ifindex);
    CHECK("at which address", to_us, 1);
    // Answered with what came: the address it was asked at.
    memcpy(b, "answer", 6);
    iov.iov_len = 6;
    CHECK("sendmsg", ERR(sendmsg(s, &m, 0)), 0);
    n = hear(17, &d, 2000);
    CHECK("the answer", n == 14 && !memcmp(d + 8, "answer", 6) && !memcmp(heard_src(), here, al()) && !memcmp(heard_dst(), far, al()), 1);
    CHECK("its ports", n > 0 && d[0] << 8 | d[1], n > 0 && port);
    CHECK("sendto", send_to(s, far, 4001, "more"), 4);
    n = hear(17, &d, 2000);
    CHECK("sent", n == 12 && (d[0] << 8 | d[1]) == port && (d[2] << 8 | d[3]) == 4001, 1);
    // From this machine too, by its own address there and by the loopback.
    int t = sock(SOCK_DGRAM);
    CHECK("sendto our address", send_to(t, here, port, "own"), 3);
    CHECK("poll", readable(s, 2000), POLLIN);
    l = sizeof(a);
    CHECK("recvfrom", recvfrom(s, b, sizeof(b), MSG_DONTWAIT, (void *) &a, &l), 3);
    CHECK("from our address", is(&a, here), 1);
    struct sockaddr_storage tn;
    own_name(t, &tn);
    CHECK("and its port", port_of(&a), port_of(&tn));
    CHECK("reply to it", sendto(s, "back", 4, 0, (void *) &a, l), 4);
    CHECK("poll", readable(t, 2000), POLLIN);
    CHECK("recv", recv(t, b, sizeof(b), MSG_DONTWAIT), 4);
    uint8_t lo[16] = {0};
    if (v6) lo[15] = 1; else lo[0] = 127, lo[3] = 1;
    CHECK("sendto the loopback", send_to(t, lo, port, "loop"), 4);
    CHECK("poll", readable(s, 2000), POLLIN);
    l = sizeof(a);
    CHECK("recvfrom", recvfrom(s, b, sizeof(b), MSG_DONTWAIT, (void *) &a, &l) == 4 && is(&a, lo), 1);
    close(t);
    // A large one, and nothing.
    static char big[9000];
    memset(big, 'x', sizeof(big) - 1);
    CHECK("a large one", send_to(s, far, 4000, big), sizeof(big) - 1);
    int got = 0;
    if (v6)
        while ((n = hear(44, &d, got ? 100 : 1000)) > 0) got += n - 8;
    else
        while (got < (int) sizeof(big) - 1 + 8 && (n = hear(17, &d, 1000)) > 0) got += n;
    CHECK("in pieces", got, sizeof(big) - 1 + 8);
    CHECK("nothing", send_to(s, far, 4000, ""), 0);
    CHECK("is sent", hear(17, &d, 1000), 8);
    say_udp(far, 4000, port, "");
    CHECK("and heard", readable(s, 2000), POLLIN);
    CHECK("recv", recv(s, b, sizeof(b), MSG_DONTWAIT), 0);
    close(s);

    part = "bound to the tun's address";
    s = sock(SOCK_DGRAM | SOCK_NONBLOCK);
    CHECK("bind", bind_to(s, here, 5397), 0);
    CHECK("getsockname", own_name(s, &a) == 0 && is(&a, here) && port_of(&a) == 5397, 1);
    t = sock(SOCK_DGRAM);
    CHECK("another", bind_to(t, here, 5397), -EADDRINUSE);
    CHECK("another address of the port", bind_to(t, lo, 5397), 0);
    close(t);
    say_udp(far, 4000, 5397, "q");
    CHECK("poll", readable(s, 2000), POLLIN);
    l = sizeof(a);
    CHECK("recvfrom", recvfrom(s, b, sizeof(b), 0, (void *) &a, &l) == 1 && is(&a, far) && port_of(&a) == 4000, 1);
    CHECK("sendto", send_to(s, far, 4000, "r"), 1);
    n = hear(17, &d, 2000);
    CHECK("from its port", n == 9 && (d[0] << 8 | d[1]) == 5397, 1);
    close(s);
    CHECK("bind elsewhere", bind_to(s = sock(SOCK_DGRAM), beyond, 5397), -EADDRNOTAVAIL);
    close(s);

    part = "connected";
    s = sock(SOCK_DGRAM);
    CHECK("connect", dial(s, far, 53), 0);
    CHECK("getsockname", own_name(s, &a) == 0 && is(&a, here) && port_of(&a) != 0, 1);
    port = port_of(&a);
    l = sizeof(a);
    CHECK("getpeername", getpeername(s, (void *) &a, &l) == 0 && is(&a, far) && port_of(&a) == 53, 1);
    say_udp(beyond, 53, port, "another's");
    say_udp(far, 54, port, "another port");
    CHECK("others are not heard", readable(s, 100), 0);
    CHECK("write", write(s, "ask", 3), 3);
    CHECK("heard", hear(17, &d, 2000), 11);
    say_udp(far, 53, port, "told");
    CHECK("poll", readable(s, 2000), POLLIN);
    CHECK("read", read(s, b, sizeof(b)), 4);
    CHECK("sendto another", send_to(s, beyond, 99, "x"), 1);
    n = hear(17, &d, 2000);
    CHECK("sent", n == 9 && (d[2] << 8 | d[3]) == 99 && !memcmp(heard_dst(), beyond, al()), 1);
    CHECK("sendto the loopback", send_to(s, lo, 9999, "x") >= 0 || errno == EINVAL || errno == ECONNREFUSED, 1);
    // An error comes to somebody who is asleep.
    pthread_t th, tr;
    struct timeval tv = {.tv_sec = 3};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct timespec t0, t1;
    pthread_create(&tr, NULL, replier, NULL);
    CHECK("send", send(s, "ask", 3, 0), 3);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&th, NULL, receiver, &s);
    pthread_join(th, NULL);
    pthread_join(tr, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    CHECK("recv", result, -ECONNREFUSED);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK("at once", ms < 700, 1);
    // Another peer, and none.
    CHECK("connect again", dial(s, beyond, 1234), 0);
    CHECK("send", send(s, "ask", 3, 0), 3);
    n = hear(17, &d, 2000);
    CHECK("sent", n == 11 && (d[2] << 8 | d[3]) == 1234 && (d[0] << 8 | d[1]) == port, 1);
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    CHECK("disconnect", ERR(connect(s, &none, sizeof(none))), 0);
    l = sizeof(a);
    CHECK("getpeername", ERR(getpeername(s, (void *) &a, &l)), -ENOTCONN);
    CHECK("send", send(s, "ask", 3, 0) < 0 ? -errno : 0, -EDESTADDRREQ);
    close(s);
    // The question glibc asks of each address it has found.
    s = sock(SOCK_DGRAM);
    CHECK("connect to port 0", dial(s, far, 0), 0);
    CHECK("getsockname", own_name(s, &a) == 0 && is(&a, here), 1);
    close(s);

    part = "to ourselves";
    s = sock(SOCK_DGRAM);
    CHECK("connect", dial(s, here, 5999), 0);
    CHECK("send", send(s, "x", 1, 0), 1);
    CHECK("nobody there", events(s, 1000) & POLLERR, POLLERR);
    CHECK("recv", recv(s, b, 1, MSG_DONTWAIT) < 0 ? -errno : 0, -ECONNREFUSED);
    close(s);
}

static void streams(void) {
    struct sockaddr_storage a, p;
    socklen_t l;
    char b[100];

    part = "a connection to ourselves";
    int ls = sock(SOCK_STREAM), c = sock(SOCK_STREAM);
    CHECK("nobody listens", dial(c, here, 6001), -ECONNREFUSED);
    CHECK("bind", bind_to(ls, here, 6001), 0);
    CHECK("getsockname", own_name(ls, &a) == 0 && is(&a, here) && port_of(&a) == 6001, 1);
    CHECK("bound, nobody listens", dial(c, here, 6001), -ECONNREFUSED);
    CHECK("listen", ERR(listen(ls, 5)), 0);
    int other = sock(SOCK_STREAM);
    CHECK("another", bind_to(other, here, 6001), -EADDRINUSE);
    uint8_t lo[16] = {0};
    if (v6) lo[15] = 1; else lo[0] = 127, lo[3] = 1;
    CHECK("not at the loopback", dial(other, lo, 6001), -ECONNREFUSED);
    close(other);
    CHECK("connect", dial(c, here, 6001), 0);
    l = sizeof(p);
    int s = accept(ls, (void *) &p, &l);
    own_name(c, &a);
    CHECK("the client", is(&p, here) && port_of(&p) == port_of(&a) && is(&a, here), 1);
    l = sizeof(a);
    CHECK("the server", getpeername(c, (void *) &a, &l) == 0 && is(&a, here) && port_of(&a) == 6001, 1);
    CHECK("its own name", own_name(s, &a) == 0 && is(&a, here) && port_of(&a) == 6001, 1);
    CHECK("write", write(c, "hello", 5), 5);
    CHECK("read", read(s, b, sizeof(b)), 5);
    close(c);
    CHECK("the end", read(s, b, sizeof(b)), 0);
    close(s);
    close(ls);

    part = "a server on every address";
    ls = sock(SOCK_STREAM);
    CHECK("bind", bind_to(ls, NULL, 0), 0);
    CHECK("listen", ERR(listen(ls, 5)), 0);
    own_name(ls, &a);
    int port = port_of(&a);
    for (int i = 0; i < 2; i++) {
        const uint8_t *to = i ? lo : here;
        c = sock(SOCK_STREAM);
        CHECK("connect", dial(c, to, port), 0);
        l = sizeof(p);
        s = accept(ls, (void *) &p, &l);
        CHECK("from", s >= 0 && is(&p, to), 1);
        CHECK("at", own_name(s, &a) == 0 && is(&a, to), 1);
        close(c);
        close(s);
    }
    close(ls);
}

static void pings(void) {
    struct sockaddr_storage a, from;
    socklen_t l = name(&a, far, 0);
    const int proto = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, ask_ = v6 ? 128 : 8, reply = v6 ? 129 : 0;
    uint8_t *d, b[200];
    for (int raw = 0; raw < 2; raw++) {
        part = raw ? "ping, a raw socket" : "ping";
        int s = socket(family(), raw ? SOCK_RAW : SOCK_DGRAM, proto);
        if (s < 0) {
            CHECK("socket", -errno, raw ? 0 : -EACCES);     // (ping_group_range)
            continue;
        }
        for (int seq = 1; seq <= 2; seq++) {
            uint8_t e[16] = {ask_, 0, 0, 0, 0x12, 0x34, 0, seq, 'p', 'i', 'n', 'g', 'p', 'i', 'n', 'g'};
            if (!v6)
                put16(e + 2, fold(sum(e, 16, 0)));
            CHECK("sendto", sendto(s, e, 16, 0, (void *) &a, l), 16);
            int n = hear(proto, &d, 2000);
            CHECK("sent", n == 16 && d[0] == ask_ && d[7] == seq && !memcmp(heard_src(), here, al()), 1);
            if (n != 16)
                continue;
            CHECK("its checksum", fold(sum(d, 16, v6 ? sum(heard_src(), 32, 0) + 58 + 16 : 0)), 0);
            uint8_t *r = room();
            memcpy(r, d, 16);
            r[0] = reply; r[2] = r[3] = 0;
            put16(r + 2, fold(sum(r, 16, v6 ? sum(far, 16, sum(here, 16, 0)) + 58 + 16 : 0)));
            send_ip(far, proto, 16);
            int h = raw && !v6 ? 20 : 0;
            CHECK("poll", readable(s, 2000), POLLIN);
            socklen_t fl = sizeof(from);
            CHECK("recvfrom", recvfrom(s, b, sizeof(b), MSG_DONTWAIT, (void *) &from, &fl), 16 + h);
            CHECK("the reply", b[h] == reply && b[h + 7] == seq && !memcmp(b + h + 8, "pingping", 8), 1);
            CHECK("from", is(&from, far), 1);
            if (h)
                CHECK("the IP header", !memcmp(b + 12, far, 4) && !memcmp(b + 16, here, 4) && b[8] == 57, 1);
        }
        close(s);
    }
    // And somebody pings us.
    part = "being pinged";
    uint8_t *r = room();
    memset(r, 0, 16);
    r[0] = ask_; r[5] = 9; r[7] = 1; r[8] = 'y';
    put16(r + 2, fold(sum(r, 16, v6 ? sum(far, 16, sum(here, 16, 0)) + 58 + 16 : 0)));
    send_ip(far, proto, 16);
    int n = hear(proto, &d, 2000);
    CHECK("answered", n == 16 && d[0] == reply && d[5] == 9 && d[8] == 'y' && !memcmp(heard_dst(), far, al()), 1);
}

// As Tailscale has it: what the program itself sends is marked, and does not go
// where all else does, a table of its own.
static void rules(void) {
    uint8_t *d;
    part = "rules";
    int before = way(beyond + 0, 0);
    uint8_t there[16];
    inet_pton(family(), v6 ? "fd77::5" : "198.51.100.5", there);
    before = way(there, 0);
    CHECK("not ours before", before == ifindex, 0);
    CHECK("a route in a table", route(RTM_NEWROUTE, there, al() * 8, TABLE, RT_SCOPE_LINK), 0);
    CHECK("again", route(RTM_NEWROUTE, there, al() * 8, TABLE, RT_SCOPE_LINK), -EEXIST);
    CHECK("which nobody asks yet", way(there, 0), before);
    CHECK("a rule for it", rule(RTM_NEWRULE, 5270, 0, TABLE, FR_ACT_TO_TBL), 0);
    CHECK("by it", way(there, 0), ifindex);
    CHECK("a rule before it", rule(RTM_NEWRULE, 5250, MARK, 0, FR_ACT_UNREACHABLE), 0);
    CHECK("for the marked", way(there, MARK), -ENETUNREACH);
    CHECK("not for others", way(there, 0), ifindex);
    int s = sock(SOCK_DGRAM), mark = MARK;
    CHECK("sendto", send_to(s, there, 1, "x"), 1);
    CHECK("goes by it", hear(17, &d, 1000), 9);
    CHECK("SO_MARK", ERR(setsockopt(s, SOL_SOCKET, SO_MARK, &mark, sizeof(mark))), 0);
    CHECK("sendto, marked", send_to(s, there, 1, "x"), -ENETUNREACH);
    close(s);
    s = sock(SOCK_STREAM);
    CHECK("SO_MARK", ERR(setsockopt(s, SOL_SOCKET, SO_MARK, &mark, sizeof(mark))), 0);
    CHECK("connect, marked", dial(s, there, 1), -ENETUNREACH);
    close(s);
    CHECK("take the rule away", rule(RTM_DELRULE, 5250, MARK, 0, FR_ACT_UNREACHABLE), 0);
    CHECK("again", rule(RTM_DELRULE, 5250, MARK, 0, FR_ACT_UNREACHABLE), -ENOENT);
    CHECK("the marked too", way(there, MARK), ifindex);
    CHECK("take the other away", rule(RTM_DELRULE, 5270, 0, TABLE, FR_ACT_TO_TBL), 0);
    CHECK("as before", way(there, 0), before);
    if (!v6)
        CHECK("the route, of another scope", route(RTM_DELROUTE, there, 32, TABLE, RT_SCOPE_UNIVERSE), -ESRCH);
    CHECK("the route", route(RTM_DELROUTE, there, al() * 8, TABLE, RT_SCOPE_NOWHERE), 0);
    CHECK("again", route(RTM_DELROUTE, there, al() * 8, TABLE, RT_SCOPE_NOWHERE), -ESRCH);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(60);
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    tun = open("/dev/net/tun", O_RDWR);
    r.ifr_flags = IFF_TUN | IFF_NO_PI;
    strcpy(r.ifr_name, "tunfirst");
    if (tun < 0 || ioctl(tun, TUNSETIFF, &r) < 0) {
        printf("%s: SKIP: no tun here: %s\n", NAME, strerror(errno));
        return 77;
    }
    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK("SIOCGIFINDEX", ERR(ioctl(s4, SIOCGIFINDEX, &r)), 0);
    ifindex = r.ifr_ifindex;
    r.ifr_flags = IFF_UP;
    CHECK("SIOCSIFFLAGS", ERR(ioctl(s4, SIOCSIFFLAGS, &r)), 0);
    for (v6 = 0; v6 < 2; v6++) {
        inet_pton(family(), v6 ? "fd0a::1" : "10.10.0.1", here);
        inet_pton(family(), v6 ? "fd0a::2" : "10.10.0.2", far);
        inet_pton(family(), v6 ? "fd0a::3" : "10.10.0.3", beyond);
        part = "address";
        CHECK("RTM_NEWADDR", address(here, v6 ? 64 : 24), 0);
        CHECK("again", address(here, v6 ? 64 : 24), -EEXIST);
        CHECK("the way", way(far, 0), ifindex);
        datagrams();
        streams();
        pings();
        rules();
    }
    v6 = 0;
    part = "gone";
    close(tun);
    usleep(50000);
    CHECK("SIOCGIFINDEX", ERR(ioctl(s4, SIOCGIFINDEX, &r)), -ENODEV);
    if (bad == 0)
        printf("%s: PASS\n", NAME);
    return bad != 0;
}
