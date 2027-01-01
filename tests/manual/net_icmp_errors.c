// net_icmp_errors.c -- what comes back when a datagram gets to nobody.
//
// A port nobody has is answered with an ICMP message, and so is a packet that has been
// passed on as often as it may be (its time to live). A raw socket hears them, which is
// how `traceroute` and `mtr` see the way, and a connected UDP socket is told
// ECONNREFUSED, which is how a resolver knows at once that a name server is not there.
// In a private network AOK said nothing, and nothing counted how often a packet was
// passed on. Nor was there ever anything in the queue of a socket that asked for its
// errors (IP_RECVERR), which is how they see it without being root.
//
// "S" sends, "R" is the router between S (10.91.0.0/24, fd91::/64) and "D"
// (10.92.0.0/24, fd92::/64), each a network namespace of this one process.
//
// Expectations measured on Linux 6.12 (x86-64, and -m32).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <linux/errqueue.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test_common.h"

#ifndef VETH_INFO_PEER
#define VETH_INFO_PEER 1
#endif
#define MUST(cond, what) do { if (!(cond)) { printf("FAIL %s: %s\n", what, strerror(errno)); exit(1); } } while (0)

static void ck(const char *what, const char *got, const char *want) {
    test_check(strcmp(got, want) == 0, "%s: got \"%s\", want \"%s\"", what, got, want);
}

// ---- a little rtnetlink ----------------------------------------------------

struct req {
    char buf[1024];
    struct nlmsghdr *hdr;
};

static void req_init(struct req *r, int type, int flags, size_t body) {
    memset(r->buf, 0, sizeof(r->buf));
    r->hdr = (struct nlmsghdr *) r->buf;
    r->hdr->nlmsg_len = NLMSG_LENGTH(body);
    r->hdr->nlmsg_type = (uint16_t) type;
    r->hdr->nlmsg_flags = (uint16_t) (NLM_F_REQUEST | flags);
    r->hdr->nlmsg_seq = 1;
}

static void *req_body(struct req *r) { return NLMSG_DATA(r->hdr); }

static struct rtattr *attr_add(struct req *r, int type, const void *data, size_t len) {
    struct rtattr *a = (struct rtattr *) (r->buf + NLMSG_ALIGN(r->hdr->nlmsg_len));
    a->rta_type = (uint16_t) type;
    a->rta_len = (uint16_t) RTA_LENGTH(len);
    if (len != 0)
        memcpy(RTA_DATA(a), data, len);
    r->hdr->nlmsg_len = NLMSG_ALIGN(r->hdr->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}

static void attr_end(struct req *r, struct rtattr *nest) {
    nest->rta_len = (uint16_t) (r->buf + r->hdr->nlmsg_len - (char *) nest);
}

// The request's ack: 0 or -errno.
static int nl_call(struct req *r) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    r->hdr->nlmsg_flags |= NLM_F_ACK;
    if (send(fd, r->buf, r->hdr->nlmsg_len, 0) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    char reply[4096];
    ssize_t n = recv(fd, reply, sizeof(reply), 0);
    close(fd);
    if (n < (ssize_t) sizeof(struct nlmsghdr))
        return -EIO;
    struct nlmsghdr *h = (struct nlmsghdr *) reply;
    if (h->nlmsg_type != NLMSG_ERROR)
        return -EIO;
    return ((struct nlmsgerr *) NLMSG_DATA(h))->error;
}

static int veth_add(const char *name, const char *peer, int peer_ns) {
    struct req r;
    req_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    attr_add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = attr_add(&r, IFLA_LINKINFO, NULL, 0);
    attr_add(&r, IFLA_INFO_KIND, "veth", 5);
    struct rtattr *data = attr_add(&r, IFLA_INFO_DATA, NULL, 0);
    struct rtattr *peer_attr = attr_add(&r, VETH_INFO_PEER, NULL, 0);
    struct ifinfomsg empty = {0};
    memcpy(r.buf + r.hdr->nlmsg_len, &empty, sizeof(empty));
    r.hdr->nlmsg_len += NLMSG_ALIGN(sizeof(empty));
    attr_add(&r, IFLA_IFNAME, peer, strlen(peer) + 1);
    attr_add(&r, IFLA_NET_NS_FD, &peer_ns, sizeof(peer_ns));
    attr_end(&r, peer_attr);
    attr_end(&r, data);
    attr_end(&r, info);
    return nl_call(&r);
}

static int link_up(const char *name) {
    struct req r;
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    struct ifinfomsg *msg = req_body(&r);
    msg->ifi_index = (int) if_nametoindex(name);
    msg->ifi_flags = IFF_UP;
    msg->ifi_change = IFF_UP;
    return msg->ifi_index == 0 ? -ENODEV : nl_call(&r);
}

static int addr_add(const char *name, const char *ip) {
    const bool v6 = strchr(ip, ':') != NULL;
    struct req r;
    req_init(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifaddrmsg));
    struct ifaddrmsg *msg = req_body(&r);
    msg->ifa_family = v6 ? AF_INET6 : AF_INET;
    msg->ifa_prefixlen = v6 ? 64 : 24;
    msg->ifa_flags = v6 ? IFA_F_NODAD : 0;
    msg->ifa_index = if_nametoindex(name);
    uint8_t a[16];
    inet_pton(msg->ifa_family, ip, a);
    attr_add(&r, IFA_LOCAL, a, v6 ? 16 : 4);
    attr_add(&r, IFA_ADDRESS, a, v6 ? 16 : 4);
    return nl_call(&r);
}

static int default_route(const char *via) {
    const bool v6 = strchr(via, ':') != NULL;
    struct req r;
    req_init(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct rtmsg));
    struct rtmsg *msg = req_body(&r);
    msg->rtm_family = v6 ? AF_INET6 : AF_INET;
    msg->rtm_table = RT_TABLE_MAIN;
    msg->rtm_protocol = RTPROT_STATIC;
    msg->rtm_scope = RT_SCOPE_UNIVERSE;
    msg->rtm_type = RTN_UNICAST;
    uint8_t a[16];
    inet_pton(msg->rtm_family, via, a);
    attr_add(&r, RTA_GATEWAY, a, v6 ? 16 : 4);
    return nl_call(&r);
}

static void write_to(const char *path, const char *text) {
    const int fd = open(path, O_WRONLY);
    MUST(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text), path);
    close(fd);
}

// ---- the namespaces --------------------------------------------------------

enum { S, R, D, SPACES };
static int spaces[SPACES];

static void enter(int which) {
    MUST(setns(spaces[which], CLONE_NEWNET) == 0, "setns");
}

static void make(int which) {
    MUST(unshare(CLONE_NEWNET) == 0, "unshare");
    spaces[which] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    MUST(spaces[which] >= 0, "the namespace's file");
    MUST(link_up("lo") == 0, "lo up");
    // (Linux lets one host be told six times at once and then once a second.)
    const char *limits[] = {"/proc/sys/net/ipv4/icmp_ratelimit", "/proc/sys/net/ipv6/icmp/ratelimit"};
    for (int i = 0; i < 2; i++) {
        const int fd = open(limits[i], O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            MUST(write(fd, "0", 1) == 1, limits[i]);
            close(fd);
        }
    }
}

static void wire(const char *name, const char *ip, const char *ip6, const char *via, const char *via6) {
    MUST(link_up(name) == 0, name);
    MUST(addr_add(name, ip) == 0, ip);
    MUST(addr_add(name, ip6) == 0, ip6);
    if (via != NULL) {
        MUST(default_route(via) == 0, via);
        MUST(default_route(via6) == 0, via6);
    }
}

// ---- sending and hearing ---------------------------------------------------

struct at {
    struct sockaddr_storage a;
    socklen_t len;
};

static struct at at(const char *ip, int port) {
    struct at at = {0};
    struct sockaddr_in6 *six = (struct sockaddr_in6 *) &at.a;
    struct sockaddr_in *four = (struct sockaddr_in *) &at.a;
    if (strchr(ip, ':') != NULL) {
        six->sin6_family = AF_INET6;
        six->sin6_port = htons((uint16_t) port);
        inet_pton(AF_INET6, ip, &six->sin6_addr);
        at.len = sizeof(*six);
    } else {
        four->sin_family = AF_INET;
        four->sin_port = htons((uint16_t) port);
        inet_pton(AF_INET, ip, &four->sin_addr);
        at.len = sizeof(*four);
    }
    return at;
}

static bool waits(int fd, int ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    return poll(&p, 1, ms) == 1;
}

static uint16_t be16(const uint8_t *p) {
    return (uint16_t) (p[0] << 8 | p[1]);
}

// The id of its own echo requests, which is said as 1234: on the machine's own network
// other programs' are heard too.
static uint16_t own_id;

static int set_ttl(int fd, bool v6, int ttl) {
    return setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_UNICAST_HOPS : IP_TTL, &ttl, sizeof(ttl));
}

// The next ICMP message a raw socket hears that is no echo request: its kind and code,
// whom it is from, and what it says of the packet it is about.
static const char *heard(int raw, bool v6, int ms) {
    static char out[200];
    uint8_t buf[2048];
    for (;;) {
        struct sockaddr_storage from;
        socklen_t len = sizeof(from);
        if (!waits(raw, ms))
            return "nothing";
        const ssize_t n = recvfrom(raw, buf, sizeof(buf), 0, (struct sockaddr *) &from, &len);
        if (n < 0)
            return strerror(errno);
        const uint8_t *m = buf + (v6 ? 0 : (buf[0] & 15) * 4), *end = buf + n;
        char who[64];
        inet_ntop(from.ss_family, v6 ? (void *) &((struct sockaddr_in6 *) &from)->sin6_addr :
                (void *) &((struct sockaddr_in *) &from)->sin_addr, who, sizeof(who));
        if (end - m < 8 || m[0] == (v6 ? 128 : 8) || (v6 && m[0] >= 130 && m[0] != 129))
            continue;
        int at = snprintf(out, sizeof(out), "%d/%d from %s", m[0], m[1], who);
        if (m[0] == (v6 ? 129 : 0)) {
            if (be16(m + 4) != own_id)
                continue;
            snprintf(out + at, sizeof(out) - (size_t) at, " id 1234 seq %d", be16(m + 6));
            return out;
        }
        const uint8_t *inner = m + 8, *l4 = inner + (v6 ? 40 : (inner[0] & 15) * 4);
        const int protocol = inner[v6 ? 6 : 9], ttl = inner[v6 ? 7 : 8];
        if (protocol == IPPROTO_UDP && be16(l4) >> 2 != 41000 >> 2)
            continue;       // (Another program's, on the machine's own network.)
        char dst[64];
        inet_ntop(from.ss_family, inner + (v6 ? 24 : 16), dst, sizeof(dst));
        at += snprintf(out + at, sizeof(out) - (size_t) at, " about %d to %s ttl %d", protocol, dst, ttl);
        if (protocol == IPPROTO_UDP)
            snprintf(out + at, sizeof(out) - (size_t) at, " ports %d %d length %d \"%.*s\"", be16(l4), be16(l4 + 2), be16(l4 + 4),
                    (int) (end - l4 - 8), l4 + 8);
        else
            snprintf(out + at, sizeof(out) - (size_t) at, " id %x seq %d", be16(l4 + 4) == own_id ? 0x1234 : be16(l4 + 4), be16(l4 + 6));
        return out;
    }
}

// What a socket that sent says next: of its error, or of what there is to read.
static const char *told(int fd) {
    static char out[120];
    char buf[64];
    struct pollfd p = {.fd = fd, .events = POLLIN};
    const int n = poll(&p, 1, 200);
    const ssize_t got = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    const int err = got < 0 ? errno : 0;
    const ssize_t again = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    snprintf(out, sizeof(out), "poll %d %x, %s, then %s", n, n == 1 ? p.revents : 0, err != 0 ? strerror(err) : "read",
            again < 0 ? strerror(errno) : "read");
    return out;
}

#define QUIET "poll 0 0, Resource temporarily unavailable, then Resource temporarily unavailable"
#define REFUSED "poll 1 8, Connection refused, then Resource temporarily unavailable"

static int udp(const char *own, int port, int ttl) {
    const struct at me = at(own, port);
    const bool v6 = me.a.ss_family == AF_INET6;
    const int fd = socket(me.a.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    MUST(fd >= 0 && bind(fd, (const struct sockaddr *) &me.a, me.len) == 0, "a UDP socket");
    if (ttl != 0)
        MUST(set_ttl(fd, v6, ttl) == 0, "its time to live");
    return fd;
}

// A datagram to a port, by a socket that is connected there and by one that is not.
static void datagram(const char *own, const char *to, int ttl, int dport, const char *hears, const char *is_told) {
    const bool v6 = strchr(own, ':') != NULL;
    const struct at there = at(to, dport);
    const int raw = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW | SOCK_CLOEXEC, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    MUST(raw >= 0, "a raw socket");
    for (int connected = 0; connected < 2; connected++) {
        char what[120];
        snprintf(what, sizeof(what), "%s, ttl %d, %s", to, ttl, connected ? "connected" : "not connected");
        const int fd = udp(own, 41000 + connected, ttl);
        ssize_t n;
        if (connected) {
            MUST(connect(fd, (const struct sockaddr *) &there.a, there.len) == 0, "connect");
            n = send(fd, "round trip", 10, 0);
        } else {
            n = sendto(fd, "round trip", 10, 0, (const struct sockaddr *) &there.a, there.len);
        }
        ck(what, n == 10 ? "sent" : strerror(errno), "sent");
        char want[200];
        snprintf(want, sizeof(want), hears, 41000 + connected);
        ck(what, heard(raw, v6, strcmp(want, "nothing") == 0 ? 300 : 3000), want);
        ck(what, told(fd), connected ? is_told : QUIET);
        close(fd);
    }
    close(raw);
}

static void echo(const char *peer, const char *to, int ttl, const char *want) {
    const struct at there = at(to, 0);
    const bool v6 = there.a.ss_family == AF_INET6;
    const int raw = socket(there.a.ss_family, SOCK_RAW | SOCK_CLOEXEC, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    MUST(raw >= 0 && set_ttl(raw, v6, ttl) == 0, "a raw socket");
    if (peer != NULL) {
        const struct at near = at(peer, 0);
        MUST(connect(raw, (const struct sockaddr *) &near.a, near.len) == 0, "connect a raw socket");
    }
    uint8_t m[16] = {v6 ? 128 : 8, 0, 0, 0, (uint8_t) (own_id >> 8), (uint8_t) own_id, 0, 7};
    unsigned sum = 0;
    for (int i = 0; i < 16; i += 2)
        sum += be16(m + i);
    sum = ~((sum & 0xffff) + (sum >> 16));
    if (!v6)
        m[2] = (uint8_t) (sum >> 8), m[3] = (uint8_t) sum;
    char what[120];
    snprintf(what, sizeof(what), "an echo request to %s, ttl %d%s%s", to, ttl, peer != NULL ? ", connected to " : "", peer != NULL ? peer : "");
    ck(what, sendto(raw, m, sizeof(m), 0, (const struct sockaddr *) &there.a, there.len) == 16 ? "sent" : strerror(errno), "sent");
    ck(what, heard(raw, v6, strcmp(want, "nothing") == 0 ? 300 : 3000), want);
    close(raw);
}

// ---- the queue of a socket that asked for its errors ------------------------

static const char *said(int error) {
    return error == ECONNREFUSED ? "refused" : error == EHOSTUNREACH ? "no route" : error == EAGAIN ? "empty" : strerror(error);
}

static int asks(int fd, bool v6) {
    const int on = 1;
    MUST(setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_RECVERR : IP_RECVERR, &on, sizeof(on)) == 0, "RECVERR");
    MUST(setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_RECVHOPLIMIT : IP_RECVTTL, &on, sizeof(on)) == 0, "RECVTTL");
    return fd;
}

// The next one: how poll says it, what was sent and where to, and the error. (A room of
// 0 is for when there should be none.)
static const char *queued(int fd, size_t room) {
    static char out[300];
    char buf[64], who[64] = "-";
    struct sockaddr_storage to = {0};
    union { char room[256]; struct cmsghdr align; } control;
    struct iovec v = {buf, room};
    struct msghdr m = {.msg_name = &to, .msg_namelen = sizeof(to), .msg_iov = &v, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof(control)};
    struct pollfd p = {.fd = fd, .events = POLLIN};
    const int n = poll(&p, 1, room == 0 ? 200 : 2000);
    v.iov_len = room == 0 ? sizeof(buf) : room;
    const ssize_t got = recvmsg(fd, &m, MSG_ERRQUEUE);
    if (got < 0) {
        snprintf(out, sizeof(out), "poll %d %x, %s", n, p.revents, said(errno));
        return out;
    }
    const bool v6 = to.ss_family == AF_INET6;
    inet_ntop(to.ss_family, v6 ? (void *) &((struct sockaddr_in6 *) &to)->sin6_addr : (void *) &((struct sockaddr_in *) &to)->sin_addr, who, sizeof(who));
    int at = snprintf(out, sizeof(out), "poll %d %x, \"", n, p.revents);
    for (ssize_t i = 0; i < got; i++)
        at += snprintf(out + at, sizeof(out) - (size_t) at, buf[i] >= ' ' && buf[i] < 127 ? "%c" : "<%x>", (unsigned char) buf[i]);
    at += snprintf(out + at, sizeof(out) - (size_t) at, "\" flags %x to %s %d", m.msg_flags, who,
            ntohs(v6 ? ((struct sockaddr_in6 *) &to)->sin6_port : ((struct sockaddr_in *) &to)->sin_port));
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c != NULL; c = CMSG_NXTHDR(&m, c)) {
        const int len = (int) (c->cmsg_len - CMSG_LEN(0));
        if (len == 4) {
            int ttl;
            memcpy(&ttl, CMSG_DATA(c), sizeof(ttl));
            at += snprintf(out + at, sizeof(out) - (size_t) at, ", %d:%d %d", c->cmsg_level, c->cmsg_type, ttl);
            continue;
        }
        struct { struct sock_extended_err e; union { struct sockaddr_in four; struct sockaddr_in6 six; } by; } told;
        memset(&told, 0, sizeof(told));
        memcpy(&told, CMSG_DATA(c), (size_t) len < sizeof(told) ? (size_t) len : sizeof(told));
        const int family = told.by.four.sin_family;
        inet_ntop(family, family == AF_INET6 ? (void *) &told.by.six.sin6_addr : (void *) &told.by.four.sin_addr, who, sizeof(who));
        at += snprintf(out + at, sizeof(out) - (size_t) at, ", %d:%d(%d) %s, %d %d/%d info %u by %s", c->cmsg_level, c->cmsg_type, len,
                said((int) told.e.ee_errno), told.e.ee_origin, told.e.ee_type, told.e.ee_code, told.e.ee_info, who);
    }
    return out;
}

#define EMPTY "poll 0 0, empty"

#define QUEUED4(to, by, TTL, error, kind) "poll 1 8, \"one\" flags 2000 to " to " 9, 0:2 " TTL ", 0:11(32) " error ", 2 " kind " info 0 by " by
#define QUEUED6(to, by, error, kind) "poll 1 8, \"one\" flags 2000 to " to " 9, 41:52 64, 41:25(44) " error ", 3 " kind " info 0 by " by

static void queue(const char *own, const char *to, int ttl, const char *want) {
    const struct at there = at(to, 9);
    for (int connected = 0; connected < 2; connected++) {
        char what[120];
        snprintf(what, sizeof(what), "the queue, %s, ttl %d, %s", to, ttl, connected ? "connected" : "not connected");
        const int fd = asks(udp(own, 0, ttl), there.a.ss_family == AF_INET6);
        if (connected)
            MUST(connect(fd, (const struct sockaddr *) &there.a, there.len) == 0, "connect");
        ck(what, sendto(fd, "one", 3, 0, (const struct sockaddr *) &there.a, there.len) == 3 ? "sent" : said(errno), "sent");
        ck(what, queued(fd, 64), want);
        struct pollfd p = {.fd = fd, .events = POLLIN};
        ck(what, poll(&p, 1, 0) == 0 ? "quiet" : "poll says something", "quiet");
        char buf[8];
        ck(what, recv(fd, buf, sizeof(buf), MSG_DONTWAIT) < 0 ? said(errno) : "read", "empty");
        ck(what, recv(fd, buf, sizeof(buf), MSG_ERRQUEUE) < 0 ? said(errno) : "read", "empty");

        // The next call is told of it too, and it stays in the queue.
        MUST(sendto(fd, "two", 3, 0, (const struct sockaddr *) &there.a, there.len) == 3, "send");
        (void) poll(&p, 1, 2000);
        const bool final = strstr(want, "refused") != NULL;
        ck(what, recv(fd, buf, sizeof(buf), 0) < 0 ? said(errno) : "read", final ? "refused" : "no route");
        struct sockaddr_storage name;
        socklen_t len = sizeof(name);
        const ssize_t n = recvfrom(fd, buf, 2, MSG_ERRQUEUE, (struct sockaddr *) &name, &len);
        ck(what, n == 2 && memcmp(buf, "tw", 2) == 0 && len == there.len ? "two" : "something else", "two");

        // And a send, which then sends nothing.
        MUST(sendto(fd, "three", 5, 0, (const struct sockaddr *) &there.a, there.len) == 5, "send");
        (void) poll(&p, 1, 2000);
        ck(what, sendto(fd, "four", 4, 0, (const struct sockaddr *) &there.a, there.len) < 0 ? said(errno) : "sent", final ? "refused" : "no route");
        int error = 0;
        len = sizeof(error);
        MUST(sendto(fd, "five", 4, 0, (const struct sockaddr *) &there.a, there.len) == 4, "send");
        (void) usleep(100000);
        (void) getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
        ck(what, said(error), final ? "refused" : "no route");
        const char *cut = queued(fd, 4);
        test_check(strstr(cut, "\"thre\" flags 2020 ") != NULL, "%s: cut short: %s", what, cut);
        test_check(strstr(queued(fd, 64), "\"five\" flags 2000 ") != NULL, "%s: the last of them", what);
        ck(what, queued(fd, 0), EMPTY);
        close(fd);
    }
}

// The machine's own network, where the answer is the host's. (Darwin's gives about ten in
// a second, and may quote no more of a datagram than its header.)
static void outside(const char *to, const char *want) {
    const struct at there = at(to, 9);
    for (int connected = 0; connected < 2; connected++) {
        char what[120], got[300], bare[300];
        snprintf(what, sizeof(what), "the queue outside, %s, %s", to, connected ? "connected" : "not connected");
        const int fd = asks(udp(to, 0, 0), there.a.ss_family == AF_INET6);
        if (connected)
            MUST(connect(fd, (const struct sockaddr *) &there.a, there.len) == 0, "connect");
        (void) usleep(300000);
        ck(what, sendto(fd, "one", 3, 0, (const struct sockaddr *) &there.a, there.len) == 3 ? "sent" : said(errno), "sent");
        snprintf(got, sizeof(got), "%s", queued(fd, 64));
        snprintf(bare, sizeof(bare), "poll 1 8, \"%s", strchr(want, '"') + 4);
        ck(what, got, strcmp(got, bare) == 0 ? bare : want);
        ck(what, queued(fd, 0), EMPTY);
        char buf[8];
        ck(what, recv(fd, buf, sizeof(buf), MSG_DONTWAIT) < 0 ? said(errno) : "read", "empty");

        (void) usleep(300000);
        MUST(sendto(fd, "two", 3, 0, (const struct sockaddr *) &there.a, there.len) == 3, "send");
        struct pollfd p = {.fd = fd, .events = POLLIN};
        (void) poll(&p, 1, 2000);
        ck(what, recv(fd, buf, sizeof(buf), MSG_DONTWAIT) < 0 ? said(errno) : "read", "refused");
        ck(what, recv(fd, buf, sizeof(buf), MSG_DONTWAIT) < 0 ? said(errno) : "read", "empty");
        ck(what, recv(fd, buf, sizeof(buf), MSG_ERRQUEUE) < 0 ? said(errno) : "taken", "taken");
        close(fd);
    }
}

// A ping's, whether its socket is one of those anybody may have or a raw one.
static void ping_queue(const char *to, int ttl, const char *want) {
    const struct at there = at(to, 0);
    const bool v6 = there.a.ss_family == AF_INET6;
    // (Without a group of its own in its user namespace this is nobody's to say.)
    const int range = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY | O_CLOEXEC);
    const bool may = range >= 0 && write(range, "0 0", 3) == 3;
    close(range);
    for (int raw = may ? 0 : 1; raw < 2; raw++) {
        const int fd = socket(there.a.ss_family, (raw ? SOCK_RAW : SOCK_DGRAM) | SOCK_CLOEXEC, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
        MUST(fd >= 0, "an ICMP socket");
        MUST(set_ttl(asks(fd, v6), v6, ttl) == 0, "its time to live");
        uint8_t m[12] = {v6 ? 128 : 8, 0, 0, 0, 0, 0, 0, 7, 'p', 'i', 'n', 'g'};
        unsigned sum = 0;
        for (int i = 0; i < 12; i += 2)
            sum += be16(m + i);
        sum = ~((sum & 0xffff) + (sum >> 16));
        if (!v6)
            m[2] = (uint8_t) (sum >> 8), m[3] = (uint8_t) sum;
        MUST(sendto(fd, m, sizeof(m), 0, (const struct sockaddr *) &there.a, there.len) == 12, "ping");
        // (Its number and checksum are the socket's own affair.)
        const char *got = queued(fd, 64), *tail = strstr(got, "<7>ping\"");
        char what[80];
        snprintf(what, sizeof(what), "the queue of a %s socket, %s", raw ? "raw" : "ping", to);
        ck(what, tail != NULL && strncmp(got, "poll 1 ", 7) == 0 ? tail : got, want);
        close(fd);
    }
}

// How far a datagram that gets there says it has come.
static void arrives(const char *own, const char *to) {
    const bool v6 = strchr(own, ':') != NULL;
    enter(D);
    const int there = udp(to, 7777, 0), on = 1;
    setsockopt(there, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_RECVHOPLIMIT : IP_RECVTTL, &on, sizeof(on));
    enter(S);
    const int fd = udp(own, 41002, 9);
    const struct at far = at(to, 7777);
    MUST(sendto(fd, "hello", 5, 0, (const struct sockaddr *) &far.a, far.len) == 5, "send");
    char buf[16], got[64] = "nothing came";
    union { char room[64]; struct cmsghdr align; } control;
    struct iovec v = {buf, sizeof(buf)};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof(control)};
    if (waits(there, 2000) && recvmsg(there, &m, 0) == 5) {
        int ttl = -1;
        if (CMSG_FIRSTHDR(&m) != NULL)
            memcpy(&ttl, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof(ttl));
        snprintf(got, sizeof(got), "ttl %d", ttl);
    }
    ck(to, got, "ttl 8");
    close(fd);
    close(there);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(60);
    // (One that is connected may name whom it sends to, and hears its peer alone. Only root
    // has a raw socket outside.)
    MUST(getrandom(&own_id, sizeof(own_id), 0) == sizeof(own_id), "getrandom");
    own_id |= 1;
    const int raw = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (raw >= 0) {
        close(raw);
        echo("127.0.0.1", "127.0.0.1", 64, "0/0 from 127.0.0.1 id 1234 seq 7");
        echo("127.0.0.1", "127.0.0.2", 64, "nothing");
        echo("::1", "::1", 64, "129/0 from ::1 id 1234 seq 7");
    }
    outside("127.0.0.1", QUEUED4("127.0.0.1", "127.0.0.1", "64", "refused", "3/3"));
    outside("::1", QUEUED6("::1", "::1", "refused", "1/4"));
    if (unshare(CLONE_NEWNET) != 0) {
        if (errno != EPERM || unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
            printf("net_icmp_errors: SKIP (no network namespace of its own: %s)\n", strerror(errno));
            return 0;
        }
    }
    make(D);
    make(S);
    make(R);
    MUST(veth_add("rs", "s0", spaces[S]) == 0, "the veth to S");
    MUST(veth_add("rd", "d0", spaces[D]) == 0, "the veth to D");
    wire("rs", "10.91.0.1", "fd91::1", NULL, NULL);
    wire("rd", "10.92.0.1", "fd92::1", NULL, NULL);
    write_to("/proc/sys/net/ipv4/ip_forward", "1");
    write_to("/proc/sys/net/ipv6/conf/all/forwarding", "1");
    enter(D);
    wire("d0", "10.92.0.2", "fd92::2", "10.92.0.1", "fd92::1");
    enter(S);
    wire("s0", "10.91.0.2", "fd91::2", "10.91.0.1", "fd91::1");

    datagram("127.0.0.1", "127.0.0.1", 0, 9, "3/3 from 127.0.0.1 about 17 to 127.0.0.1 ttl 64 ports %d 9 length 18 \"round trip\"", REFUSED);
    datagram("::1", "::1", 0, 9, "1/4 from ::1 about 17 to ::1 ttl 64 ports %d 9 length 18 \"round trip\"", REFUSED);
    datagram("10.91.0.2", "10.91.0.2", 0, 9, "3/3 from 10.91.0.2 about 17 to 10.91.0.2 ttl 64 ports %d 9 length 18 \"round trip\"", REFUSED);
    datagram("10.91.0.2", "10.91.0.1", 1, 9, "3/3 from 10.91.0.1 about 17 to 10.91.0.1 ttl 1 ports %d 9 length 18 \"round trip\"", REFUSED);
    datagram("10.91.0.2", "10.92.0.2", 1, 9, "11/0 from 10.91.0.1 about 17 to 10.92.0.2 ttl 1 ports %d 9 length 18 \"round trip\"", QUIET);
    datagram("10.91.0.2", "10.92.0.2", 2, 9, "3/3 from 10.92.0.2 about 17 to 10.92.0.2 ttl 1 ports %d 9 length 18 \"round trip\"", REFUSED);
    datagram("fd91::2", "fd92::2", 1, 9, "3/0 from fd91::1 about 17 to fd92::2 ttl 1 ports %d 9 length 18 \"round trip\"", QUIET);
    datagram("fd91::2", "fd92::2", 2, 9, "1/4 from fd92::2 about 17 to fd92::2 ttl 1 ports %d 9 length 18 \"round trip\"", REFUSED);
    arrives("10.91.0.2", "10.92.0.2");
    arrives("fd91::2", "fd92::2");

    echo("127.0.0.1", "127.0.0.1", 64, "0/0 from 127.0.0.1 id 1234 seq 7");
    echo("127.0.0.1", "127.0.0.2", 64, "nothing");
    echo(NULL, "10.91.0.1", 1, "0/0 from 10.91.0.1 id 1234 seq 7");
    echo(NULL, "10.92.0.2", 1, "11/0 from 10.91.0.1 about 1 to 10.92.0.2 ttl 1 id 1234 seq 7");
    echo(NULL, "10.92.0.2", 2, "0/0 from 10.92.0.2 id 1234 seq 7");
    echo(NULL, "fd92::2", 1, "3/0 from fd91::1 about 58 to fd92::2 ttl 1 id 1234 seq 7");
    echo(NULL, "fd92::2", 2, "129/0 from fd92::2 id 1234 seq 7");

    queue("127.0.0.1", "127.0.0.1", 0, QUEUED4("127.0.0.1", "127.0.0.1", "64", "refused", "3/3"));
    queue("::1", "::1", 0, QUEUED6("::1", "::1", "refused", "1/4"));
    queue("10.91.0.2", "10.92.0.2", 1, QUEUED4("10.92.0.2", "10.91.0.1", "64", "no route", "11/0"));
    queue("10.91.0.2", "10.92.0.2", 2, QUEUED4("10.92.0.2", "10.92.0.2", "63", "refused", "3/3"));
    queue("fd91::2", "fd92::2", 1, QUEUED6("fd92::2", "fd91::1", "no route", "3/0"));
    ping_queue("10.92.0.2", 1, "<7>ping\" flags 2000 to 10.92.0.2 0, 0:2 64, 0:11(32) no route, 2 11/0 info 0 by 10.91.0.1");
    ping_queue("fd92::2", 1, "<7>ping\" flags 2000 to fd92::2 0, 41:52 64, 41:25(44) no route, 3 3/0 info 0 by fd91::1");

    // A router that does not pass anything on says nothing either.
    enter(R);
    write_to("/proc/sys/net/ipv4/ip_forward", "0");
    enter(S);
    datagram("10.91.0.2", "10.92.0.2", 1, 9, "nothing", QUIET);
    return finish_suite("net_icmp_errors");
}
