// A namespace that forwards for others: a bridge, address translation and
// packet-filter rules, which is what a container engine's default network is.
//
// "R" is the router, the test's own network namespace. A and C are on a bridge
// there (10.99.0.0/24), B on a veth pair of its own (10.98.0.0/24), so nothing
// here needs the machine's network. The rules are written as nft would write
// them, with no nft. Everything is one process with a socket in each
// namespace. As an ordinary user it runs in a user namespace.
//
//   bridge       A reaches C, and C sees A's own address: what stays on the
//                bridge is not translated
//   off          with net.ipv4.ip_forward 0, A does not reach B
//   masquerade   with it 1, A reaches B, over TCP and UDP, and B sees R's
//                address; data and the answer come back
//   drop         a rule in the forward chain keeps A from B's port 81
//   dnat         B connects to R's port 8099 and is A's port 80; A sees B, and
//                B still sees R; the same for a datagram
//   moved        the bridge itself goes to no other namespace
//   tunnel       what A sends out by a tun of R's has R's address there. The
//                answer to its ping finds A, by A's own number, and so does what
//                a router beyond says of a ping or a datagram (IPv4 and IPv6)
//   removed      without the tables B sees A's own address, and port 8099 is
//                refused
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "nft_batch.h"

#define NAME "net_bridge_nat"
static int failures;

#define CHECK(cond, ...) do { if (!(cond)) { printf(NAME ": " __VA_ARGS__); printf(" (errno %d: %s)\n", errno, strerror(errno)); failures++; } } while (0)
#define MUST(cond, ...) do { if (!(cond)) { printf(NAME ": " __VA_ARGS__); printf(" (errno %d: %s)\n", errno, strerror(errno)); fflush(stdout); exit(1); } } while (0)

#ifndef VETH_INFO_PEER
#define VETH_INFO_PEER 1
#endif

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return errno;
    ssize_t n = write(fd, text, strlen(text));
    int err = n < 0 ? errno : 0;
    close(fd);
    return err;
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

static int veth_add(const char *name, const char *peer, pid_t peer_ns_pid) {
    struct req r;
    req_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    attr_add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = attr_add(&r, IFLA_LINKINFO, NULL, 0);
    attr_add(&r, IFLA_INFO_KIND, "veth", 5);
    struct rtattr *data = attr_add(&r, IFLA_INFO_DATA, NULL, 0);
    struct rtattr *peer_attr = attr_add(&r, VETH_INFO_PEER, NULL, 0);
    // The peer's own ifinfomsg, then its attributes.
    struct ifinfomsg empty = {0};
    memcpy(r.buf + r.hdr->nlmsg_len, &empty, sizeof(empty));
    r.hdr->nlmsg_len += NLMSG_ALIGN(sizeof(empty));
    attr_add(&r, IFLA_IFNAME, peer, strlen(peer) + 1);
    if (peer_ns_pid > 0) {
        uint32_t pid = (uint32_t) peer_ns_pid;
        attr_add(&r, IFLA_NET_NS_PID, &pid, sizeof(pid));
    }
    attr_end(&r, peer_attr);
    attr_end(&r, data);
    attr_end(&r, info);
    return nl_call(&r);
}

static int link_add_kind(const char *name, const char *kind) {
    struct req r;
    req_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    attr_add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = attr_add(&r, IFLA_LINKINFO, NULL, 0);
    attr_add(&r, IFLA_INFO_KIND, kind, strlen(kind) + 1);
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

static int addr_add(const char *name, const char *ip, int prefix) {
    struct req r;
    req_init(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifaddrmsg));
    struct ifaddrmsg *msg = req_body(&r);
    const bool v6 = strchr(ip, ':') != NULL;
    msg->ifa_family = v6 ? AF_INET6 : AF_INET;
    msg->ifa_prefixlen = (uint8_t) prefix;
    msg->ifa_flags = v6 ? IFA_F_NODAD : 0;
    msg->ifa_index = if_nametoindex(name);
    struct in6_addr a;
    inet_pton(msg->ifa_family, ip, &a);
    attr_add(&r, IFA_LOCAL, &a, v6 ? 16 : 4);
    attr_add(&r, IFA_ADDRESS, &a, v6 ? 16 : 4);
    return msg->ifa_index == 0 ? -ENODEV : nl_call(&r);
}


static int link_master(const char *name, const char *master) {
    struct req r;
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    struct ifinfomsg *msg = req_body(&r);
    msg->ifi_index = (int) if_nametoindex(name);
    uint32_t index = if_nametoindex(master);
    attr_add(&r, IFLA_MASTER, &index, sizeof(index));
    return msg->ifi_index == 0 || index == 0 ? -ENODEV : nl_call(&r);
}

static int link_move(const char *name, pid_t where) {
    struct req r;
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    struct ifinfomsg *msg = req_body(&r);
    msg->ifi_index = (int) if_nametoindex(name);
    uint32_t pid = (uint32_t) where;
    attr_add(&r, IFLA_NET_NS_PID, &pid, sizeof(pid));
    return msg->ifi_index == 0 ? -ENODEV : nl_call(&r);
}

static int default_route(const char *via) {
    struct req r;
    req_init(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct rtmsg));
    struct rtmsg *msg = req_body(&r);
    const bool v6 = strchr(via, ':') != NULL;
    msg->rtm_family = v6 ? AF_INET6 : AF_INET;
    msg->rtm_table = RT_TABLE_MAIN;
    msg->rtm_protocol = RTPROT_STATIC;
    msg->rtm_scope = RT_SCOPE_UNIVERSE;
    msg->rtm_type = RTN_UNICAST;
    struct in6_addr a;
    inet_pton(msg->rtm_family, via, &a);
    attr_add(&r, RTA_GATEWAY, &a, v6 ? 16 : 4);
    return nl_call(&r);
}

// ---- rules ------------------------------------------------------------------

static void match_dport(uint8_t proto, uint16_t port) {
    struct nlattr *e = expr("meta");
    put_u32(NFTA_META_DREG, NFT_REG_1);
    put_u32(NFTA_META_KEY, NFT_META_L4PROTO);
    expr_end(e);
    cmp_eq(&proto, 1);
    load_payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2);
    port = htons(port);
    cmp_eq(&port, 2);
}

static void immediate(int reg, const void *value, size_t len) {
    struct nlattr *e = expr("immediate");
    put_u32(NFTA_IMMEDIATE_DREG, (uint32_t) reg);
    struct nlattr *d = nest(NFTA_IMMEDIATE_DATA);
    put(NFTA_DATA_VALUE, value, len);
    nest_end(d);
    expr_end(e);
}

static void rule_dnat(uint8_t proto, uint16_t port, const char *to, uint16_t to_port) {
    rule_begin("nat", "pre");
    match_dport(proto, port);
    struct in_addr a;
    inet_pton(AF_INET, to, &a);
    immediate(NFT_REG_1, &a, sizeof(a));
    to_port = htons(to_port);
    immediate(NFT_REG_2, &to_port, sizeof(to_port));
    struct nlattr *e = expr("nat");
    put_u32(NFTA_NAT_TYPE, NFT_NAT_DNAT);
    put_u32(NFTA_NAT_FAMILY, NFPROTO_IPV4);
    put_u32(NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
    put_u32(NFTA_NAT_REG_PROTO_MIN, NFT_REG_2);
    expr_end(e);
    rule_end();
}

static int rules_add(void) {
    batch_start();
    nft_table(NFT_MSG_NEWTABLE, "nat");
    nft_chain("nat", "pre", "nat", NF_INET_PRE_ROUTING, -100);
    nft_chain("nat", "post", "nat", NF_INET_POST_ROUTING, 100);
    nft_table(NFT_MSG_NEWTABLE, "filter");
    nft_chain("filter", "fwd", "filter", NF_INET_FORWARD, 0);
    rule_dnat(IPPROTO_TCP, 8099, "10.99.0.2", 80);
    rule_dnat(IPPROTO_UDP, 8053, "10.99.0.2", 53);
    rule_begin("nat", "post");
    load_payload(NFT_PAYLOAD_NETWORK_HEADER, 12, 4);
    struct in_addr a;
    inet_pton(AF_INET, "10.99.0.2", &a);
    cmp_eq(&a, sizeof(a));
    expr_end(expr("masq"));
    rule_end();
    rule_begin("filter", "fwd");
    match_dport(IPPROTO_TCP, 81);
    verdict(NF_DROP, NULL);
    rule_end();
    return batch_send();
}

static int rules_remove(void) {
    batch_start();
    nft_table(NFT_MSG_DELTABLE, "nat");
    nft_table(NFT_MSG_DELTABLE, "filter");
    return batch_send();
}

// ---- namespaces and sockets --------------------------------------------------

enum { R, A, B, C, NS_COUNT };
static int ns_fd[NS_COUNT];
static pid_t ns_pid[NS_COUNT];

static void enter(int ns) { MUST(setns(ns_fd[ns], CLONE_NEWNET) == 0, "setns"); }

static void ns_make(int ns) {
    int ready[2];
    MUST(pipe(ready) == 0, "pipe");
    ns_pid[ns] = fork();
    if (ns_pid[ns] == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        char c = unshare(CLONE_NEWNET) == 0 ? 'y' : 'n';
        if (write(ready[1], &c, 1) != 1)
            _exit(1);
        pause();
        _exit(0);
    }
    char c = 'n', path[64];
    MUST(read(ready[0], &c, 1) == 1 && c == 'y', "a network namespace");
    close(ready[0]);
    close(ready[1]);
    snprintf(path, sizeof(path), "/proc/%d/ns/net", (int) ns_pid[ns]);
    MUST((ns_fd[ns] = open(path, O_RDONLY | O_CLOEXEC)) >= 0, "open %s", path);
}

static int sock_in(int ns, int type) {
    enter(ns);
    int fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);
    enter(R);
    MUST(fd >= 0, "socket");
    return fd;
}

static struct sockaddr_in at(const char *ip, uint16_t port) {
    struct sockaddr_in s = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &s.sin_addr);
    return s;
}

static int server(int ns, int type, uint16_t port) {
    int fd = sock_in(ns, type);
    struct sockaddr_in s = at("0.0.0.0", port);
    MUST(bind(fd, (struct sockaddr *) &s, sizeof(s)) == 0, "bind");
    MUST(type != SOCK_STREAM || listen(fd, 8) == 0, "listen");
    return fd;
}

// Connect from `ns`: a descriptor, or -errno; -ETIMEDOUT when nothing has
// answered within `ms`.
static int dial(int ns, const char *ip, uint16_t port, int ms) {
    int fd = sock_in(ns, SOCK_STREAM | SOCK_NONBLOCK);
    struct sockaddr_in s = at(ip, port);
    int err = connect(fd, (struct sockaddr *) &s, sizeof(s)) == 0 ? 0 : errno;
    if (err == EINPROGRESS) {
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        socklen_t len = sizeof(err);
        if (poll(&p, 1, ms) == 0)
            err = ETIMEDOUT;
        else
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
    }
    if (err != 0) {
        close(fd);
        return -err;
    }
    fcntl(fd, F_SETFL, 0);
    return fd;
}

static bool readable(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    return poll(&p, 1, 3000) == 1;
}

static bool says(int from, int to, const char *text) {
    char buf[64] = "";
    size_t len = strlen(text);
    return write(from, text, len) == (ssize_t) len && readable(to) &&
        read(to, buf, sizeof(buf) - 1) == (ssize_t) len && strcmp(buf, text) == 0;
}

static const char *ip_of(const struct sockaddr_in *s) {
    static char text[2][INET_ADDRSTRLEN];
    static int turn;
    turn ^= 1;
    return inet_ntop(AF_INET, &s->sin_addr, text[turn], INET_ADDRSTRLEN);
}

// A connection from `ns` to ip:port that `listener` accepts, seen from
// `seen_as`.
static void tcp_case(const char *what, int ns, const char *ip, uint16_t port, int listener,
        const char *seen_as) {
    int fd = dial(ns, ip, port, 3000);
    if (fd < 0)
        errno = -fd;
    CHECK(fd >= 0, "%s: no connection to %s:%d", what, ip, port);
    if (fd < 0)
        return;
    struct sockaddr_in peer = {0};
    socklen_t len = sizeof(peer);
    int got = readable(listener) ? accept(listener, (struct sockaddr *) &peer, &len) : -1;
    CHECK(got >= 0, "%s: the listener got no connection", what);
    if (got >= 0) {
        CHECK(strcmp(ip_of(&peer), seen_as) == 0, "%s: the server sees %s, not %s", what, ip_of(&peer), seen_as);
        len = sizeof(peer);
        CHECK(getpeername(fd, (struct sockaddr *) &peer, &len) == 0 && strcmp(ip_of(&peer), ip) == 0 &&
                ntohs(peer.sin_port) == port, "%s: the client's peer is %s:%d", what, ip_of(&peer), ntohs(peer.sin_port));
        CHECK(says(fd, got, "question"), "%s: nothing got to the server", what);
        CHECK(says(got, fd, "answer"), "%s: nothing came back", what);
    }
    close(fd);
    if (got >= 0)
        close(got);
}

static void udp_case(const char *what, int ns, const char *ip, uint16_t port, int receiver, const char *seen_as) {
    int fd = sock_in(ns, SOCK_DGRAM);
    struct sockaddr_in s = at(ip, port), from = {0};
    socklen_t len = sizeof(from);
    char buf[32] = "";
    CHECK(sendto(fd, "ask", 3, 0, (struct sockaddr *) &s, sizeof(s)) == 3, "%s: sendto", what);
    if (readable(receiver) && recvfrom(receiver, buf, sizeof(buf) - 1, 0, (struct sockaddr *) &from, &len) == 3) {
        CHECK(strcmp(ip_of(&from), seen_as) == 0, "%s: the server sees %s, not %s", what, ip_of(&from), seen_as);
        CHECK(sendto(receiver, "tell", 4, 0, (struct sockaddr *) &from, len) == 4, "%s: the reply", what);
        len = sizeof(from);
        CHECK(readable(fd) && recvfrom(fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *) &from, &len) == 4,
                "%s: no reply", what);
        CHECK(strcmp(ip_of(&from), ip) == 0 && ntohs(from.sin_port) == port,
                "%s: the reply is from %s:%d", what, ip_of(&from), ntohs(from.sin_port));
    } else {
        CHECK(false, "%s: no datagram", what);
    }
    close(fd);
}

// ---- a tunnel, whose far side is played here ---------------------------------

static int tun;

static uint32_t sum_of(const uint8_t *p, size_t n, uint32_t sum) {
    for (size_t i = 0; i < n; i++)
        sum += i % 2 == 0 ? (uint32_t) p[i] << 8 : p[i];
    return sum;
}

static void put_sum(uint8_t *at, uint32_t sum) {
    while (sum >> 16 != 0)
        sum = (sum & 0xffff) + (sum >> 16);
    sum = ~sum;
    at[0] = (uint8_t) (sum >> 8), at[1] = (uint8_t) sum;
}

// An ICMP message from `from` to the one that sent `about`.
static void tun_says(const uint8_t *about, const char *from, uint8_t type, uint8_t code, const uint8_t *body, size_t len) {
    const bool v6 = about[0] >> 4 == 6;
    const size_t head = v6 ? 40 : 20;
    uint8_t p[256] = {0}, *msg = p + head;
    MUST(head + 4 + len <= sizeof(p), "too long");
    if (v6) {
        p[0] = 0x60, p[5] = (uint8_t) (4 + len), p[6] = IPPROTO_ICMPV6, p[7] = 60;
        inet_pton(AF_INET6, from, p + 8);
        memcpy(p + 24, about + 8, 16);
    } else {
        p[0] = 0x45, p[3] = (uint8_t) (head + 4 + len), p[8] = 60, p[9] = IPPROTO_ICMP;
        inet_pton(AF_INET, from, p + 12);
        memcpy(p + 16, about + 12, 4);
        put_sum(p + 10, sum_of(p, 20, 0));
    }
    msg[0] = type, msg[1] = code;
    memcpy(msg + 4, body, len);
    put_sum(msg + 2, sum_of(msg, 4 + len, v6 ? sum_of(p + 8, 32, (uint32_t) (4 + len) + IPPROTO_ICMPV6) : 0));
    MUST(write(tun, p, head + 4 + len) == (ssize_t) (head + 4 + len), "write to the tun");
}

// What A sent out by it: of the protocol, and to there. The bytes after the address, or NULL.
static const uint8_t *tun_hears(uint8_t p[512], bool v6, uint8_t proto, const char *to, const char *as) {
    uint8_t dst[16], src[16];
    inet_pton(v6 ? AF_INET6 : AF_INET, to, dst);
    inet_pton(v6 ? AF_INET6 : AF_INET, as, src);
    struct pollfd wait = {.fd = tun, .events = POLLIN};
    while (poll(&wait, 1, 2000) == 1) {
        memset(p, 0, 512);
        if (read(tun, p, 512) < 28 || p[0] >> 4 != (v6 ? 6 : 4) || p[v6 ? 6 : 9] != proto || memcmp(p + (v6 ? 24 : 16), dst, v6 ? 16 : 4) != 0)
            continue;
        CHECK(memcmp(p + (v6 ? 8 : 12), src, v6 ? 16 : 4) == 0, "tunnel: what went out is not from %s", as);
        CHECK(p[v6 ? 7 : 8] == 63, "tunnel: it went out with %d hops left", p[v6 ? 7 : 8]);
        return p + (v6 ? 40 : 20);
    }
    return NULL;
}

// The next ICMP message of that kind at the raw socket, and who it is from.
static ssize_t icmp_heard(int raw, bool v6, uint8_t type, uint8_t out[512], char from[INET6_ADDRSTRLEN], int *ttl) {
    uint8_t p[512];
    struct pollfd wait = {.fd = raw, .events = POLLIN};
    while (poll(&wait, 1, 2000) == 1) {
        struct sockaddr_storage a;
        uint8_t control[64];
        struct iovec iov = {p, sizeof(p)};
        struct msghdr m = {.msg_name = &a, .msg_namelen = sizeof(a), .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
        const ssize_t n = recvmsg(raw, &m, 0), head = v6 ? 0 : 20;
        if (n < head + 8 || p[head] != type)
            continue;
        const struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        *ttl = !v6 ? p[8] : c != NULL ? *(const int *) CMSG_DATA(c) : -1;
        inet_ntop(a.ss_family, v6 ? (void *) &((struct sockaddr_in6 *) &a)->sin6_addr : (void *) &((struct sockaddr_in *) &a)->sin_addr, from, INET6_ADDRSTRLEN);
        memcpy(out, p + head, (size_t) (n - head));
        return n - head;
    }
    return -1;
}

static void tunnel(bool v6) {
    const char *far = v6 ? "fd97::9" : "10.97.0.9", *router = v6 ? "fd97::77" : "10.97.0.77", *as = v6 ? "fd97::1" : "10.97.0.1",
        *own = v6 ? "fd99::2" : "10.99.0.2", *what = v6 ? "IPv6" : "IPv4";
    const int family = v6 ? AF_INET6 : AF_INET, on = 1;
    enter(A);
    const int raw = socket(family, SOCK_RAW | SOCK_CLOEXEC, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP), udp = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    enter(R);
    MUST(raw >= 0 && udp >= 0, "sockets");
    if (v6)
        setsockopt(raw, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
    struct sockaddr_storage to = {.ss_family = (sa_family_t) family};
    inet_pton(family, far, v6 ? (void *) &((struct sockaddr_in6 *) &to)->sin6_addr : (void *) &((struct sockaddr_in *) &to)->sin_addr);
    const socklen_t len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);

    uint8_t echo[12] = {v6 ? 128 : 8, 0, 0, 0, 0x12, 0x34, 0, 7, 'p', 'i', 'n', 'g'}, p[512], got[512];
    put_sum(echo + 2, sum_of(echo, sizeof(echo), 0));
    char from[INET6_ADDRSTRLEN];
    int ttl = -1;
    ssize_t n;
    // An answer.
    CHECK(sendto(raw, echo, sizeof(echo), 0, (void *) &to, len) == sizeof(echo), "%s: ping", what);
    const uint8_t *sent = tun_hears(p, v6, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, far, as);
    CHECK(sent != NULL && sent[0] == echo[0] && memcmp(sent + 6, echo + 6, 6) == 0, "%s: the ping did not come out", what);
    if (sent != NULL) {
        tun_says(p, far, v6 ? 129 : 0, 0, sent + 4, 8);
        n = icmp_heard(raw, v6, v6 ? 129 : 0, got, from, &ttl);
        CHECK(n == 12 && memcmp(got + 4, echo + 4, 8) == 0 && strcmp(from, far) == 0 && ttl == 59,
                "%s: the answer: %d bytes, number %02x%02x, from %s, %d hops left", what, (int) n, got[4], got[5], n < 0 ? "nobody" : from, ttl);
    }
    // A router beyond it has had enough of the next.
    CHECK(sendto(raw, echo, sizeof(echo), 0, (void *) &to, len) == sizeof(echo), "%s: ping again", what);
    sent = tun_hears(p, v6, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, far, as);
    const size_t head = v6 ? 40 : 20;
    uint8_t body[4 + 52] = {0}, mine[16];
    inet_pton(family, own, mine);
    CHECK(sent != NULL, "%s: the second ping did not come out", what);
    if (sent != NULL) {
        memcpy(body + 4, p, head + 12);
        tun_says(p, router, v6 ? 3 : 11, 0, body, 4 + head + 12);
        n = icmp_heard(raw, v6, v6 ? 3 : 11, got, from, &ttl);
        const uint8_t *about = got + 8;
        CHECK(n >= (ssize_t) (8 + head + 8) && strcmp(from, router) == 0, "%s: a router's word: %d bytes from %s", what, (int) n, n < 0 ? "nobody" : from);
        CHECK(n >= (ssize_t) (8 + head + 8) && memcmp(about + (v6 ? 8 : 12), mine, v6 ? 16 : 4) == 0 && memcmp(about + head + 4, echo + 4, 4) == 0,
                "%s: it is not about what was sent: number %02x%02x", what, about[head + 4], about[head + 5]);
    }
    // And nobody has the port of a datagram.
    if (v6)
        ((struct sockaddr_in6 *) &to)->sin6_port = htons(9);
    else
        ((struct sockaddr_in *) &to)->sin_port = htons(9);
    MUST(connect(udp, (void *) &to, len) == 0 && send(udp, "ask", 3, 0) == 3, "%s: a datagram", what);
    sent = tun_hears(p, v6, IPPROTO_UDP, far, as);
    CHECK(sent != NULL, "%s: the datagram did not come out", what);
    if (sent != NULL) {
        memcpy(body + 4, p, head + 11);
        tun_says(p, far, v6 ? 1 : 3, v6 ? 4 : 3, body, 4 + head + 11);
        struct pollfd wait = {.fd = udp, .events = POLLIN};
        const int woke = poll(&wait, 1, 2000);
        char c;
        n = recv(udp, &c, 1, MSG_DONTWAIT);
        CHECK(woke == 1 && n < 0 && errno == ECONNREFUSED, "%s: a port nobody has: poll %d, recv %d", what, woke, (int) n);
        // One that waits for an answer is told at once, in A and here.
        for (int i = 0; i < 2; i++) {
            const int s = i == 0 ? udp : socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            const struct timeval limit = {3, 0};
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
            MUST((i == 0 || connect(s, (void *) &to, len) == 0) && send(s, "ask", 3, 0) == 3, "%s: another", what);
            const pid_t child = fork();
            if (child == 0) {
                struct pollfd in = {.fd = tun, .events = POLLIN};
                while (poll(&in, 1, 2000) == 1 && read(tun, p, sizeof(p)) > 0 && p[v6 ? 6 : 9] != IPPROTO_UDP)
                    ;
                usleep(200000);
                memcpy(body + 4, p, head + 11);
                tun_says(p, far, v6 ? 1 : 3, v6 ? 4 : 3, body, 4 + head + 11);
                _exit(0);
            }
            n = recv(s, &c, 1, 0);
            CHECK(n < 0 && errno == ECONNREFUSED, "%s: who waits %s hears %d", what, i == 0 ? "in A" : "here", (int) n);
            waitpid(child, NULL, 0);
            if (i != 0)
                close(s);
        }
    }
    close(raw);
    close(udp);
}

// The largest packet that goes from there to `to`, as its socket says.
static int mtu_to(int ns, const char *to) {
    const bool v6 = strchr(to, ':') != NULL;
    enter(ns);
    const int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    enter(R);
    struct sockaddr_storage a = {.ss_family = v6 ? AF_INET6 : AF_INET};
    inet_pton(a.ss_family, to, v6 ? (void *) &((struct sockaddr_in6 *) &a)->sin6_addr : (void *) &((struct sockaddr_in *) &a)->sin_addr);
    *(v6 ? &((struct sockaddr_in6 *) &a)->sin6_port : &((struct sockaddr_in *) &a)->sin_port) = htons(9);
    int is = -1;
    socklen_t len = sizeof(is);
    if (connect(fd, (void *) &a, v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in)) < 0 ||
            getsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? 24 /* IPV6_MTU */ : 14 /* IP_MTU */, &is, &len) < 0)
        is = -errno;
    close(fd);
    return is;
}

static void mtus(bool v6) {
    static const struct { int ns; const char *to[2]; int want[2]; } all[] = {
        {R, {"10.97.0.9", "fd97::9"}, {1280, 1280}},      // by the tun
        {R, {"10.97.0.1", "fd97::1"}, {65535, 65536}},    // its own address
        {A, {"10.99.0.1", "fd99::1"}, {1500, 1500}},
        {A, {"10.99.0.2", "fd99::2"}, {65535, 65536}},
        {A, {"10.97.0.9", "fd97::9"}, {1500, 1500}},      // (that it gets smaller is not known yet)
        {A, {"127.0.0.1", "::1"}, {65535, 65536}},
    };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        const int is = mtu_to(all[i].ns, all[i].to[v6]);
        CHECK(is == all[i].want[v6], "the largest packet to %s is %d, wanted %d", all[i].to[v6], is, all[i].want[v6]);
    }
}

static void tunnels(void) {
    tun = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    struct ifreq r = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    strcpy(r.ifr_name, "t0");
    if (tun < 0 || ioctl(tun, TUNSETIFF, &r) < 0) {
        printf(NAME ": no tun here (%s)\n", strerror(errno));
        close(tun);
        return;
    }
    MUST(addr_add("t0", "10.97.0.1", 24) == 0 && addr_add("t0", "fd97::1", 64) == 0 && link_up("t0") == 0, "the tun's addresses");
    const int any = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    r.ifr_mtu = 1280;
    MUST(ioctl(any, SIOCSIFMTU, &r) == 0, "the tun's largest packet");
    close(any);
    mtus(false);
    tunnel(false);
    nft_family = NFPROTO_IPV6;
    batch_start();
    nft_table(NFT_MSG_NEWTABLE, "nat");
    nft_chain("nat", "post", "nat", NF_INET_POST_ROUTING, 100);
    rule_begin("nat", "post");
    load_payload(NFT_PAYLOAD_NETWORK_HEADER, 8, 16);
    struct in6_addr a;
    inet_pton(AF_INET6, "fd99::2", &a);
    cmp_eq(&a, sizeof(a));
    expr_end(expr("masq"));
    rule_end();
    int err = batch_send();
    nft_family = NFPROTO_IPV4;
    MUST(err == 0, "the IPv6 rule: %s", strerror(-err));
    MUST(addr_add("br", "fd99::1", 64) == 0, "the bridge's IPv6 address");
    enter(A);
    MUST(addr_add("ea", "fd99::2", 64) == 0 && default_route("fd99::1") == 0, "A's IPv6 address");
    enter(R);
    MUST(write_file("/proc/sys/net/ipv6/conf/all/forwarding", "1") == 0, "forwarding");
    mtus(true);
    tunnel(true);
    close(tun);
}

int main(void) {
    alarm(60);
    bool root = geteuid() == 0;
    int uid = (int) geteuid(), gid = (int) getegid();
    if (unshare(CLONE_NEWNET | (root ? 0 : CLONE_NEWUSER)) < 0) {
        printf(NAME ": SKIP (no network namespace here: %s)\n", strerror(errno));
        return 77;
    }
    if (!root) {
        char map[64];
        write_file("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %d 1", uid);
        MUST(write_file("/proc/self/uid_map", map) == 0, "uid_map");
        snprintf(map, sizeof(map), "0 %d 1", gid);
        MUST(write_file("/proc/self/gid_map", map) == 0, "gid_map");
    }
    MUST((ns_fd[R] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC)) >= 0, "open the network namespace");
    for (int i = A; i < NS_COUNT; i++)
        ns_make(i);

    static const struct { int ns; const char *near, *far, *ip, *gateway; } ports[] = {
        {A, "va", "ea", "10.99.0.2", "10.99.0.1"},
        {C, "vc", "ec", "10.99.0.3", "10.99.0.1"},
        {B, "vb", "eb", "10.98.0.2", "10.98.0.1"},
    };
    MUST(link_up("lo") == 0, "lo up");
    int err = link_add_kind("br", "bridge");
    MUST(err == 0, "ip link add br type bridge: %s", strerror(-err));
    MUST(addr_add("br", "10.99.0.1", 24) == 0 && link_up("br") == 0, "the bridge's address");
    for (int i = 0; i < 3; i++) {
        MUST(veth_add(ports[i].near, ports[i].far, ns_pid[ports[i].ns]) == 0, "veth %s", ports[i].near);
        if (ports[i].ns != B)
            MUST((err = link_master(ports[i].near, "br")) == 0, "%s into the bridge: %s", ports[i].near, strerror(-err));
        else
            MUST(addr_add("vb", "10.98.0.1", 24) == 0, "vb's address");
        MUST(link_up(ports[i].near) == 0, "%s up", ports[i].near);
        enter(ports[i].ns);
        MUST(link_up("lo") == 0 && addr_add(ports[i].far, ports[i].ip, 24) == 0 && link_up(ports[i].far) == 0 &&
                default_route(ports[i].gateway) == 0, "%s", ports[i].far);
        enter(R);
    }
    int a80 = server(A, SOCK_STREAM, 80), a53 = server(A, SOCK_DGRAM, 53);
    int b80 = server(B, SOCK_STREAM, 80), b81 = server(B, SOCK_STREAM, 81), b53 = server(B, SOCK_DGRAM, 53);
    int c80 = server(C, SOCK_STREAM, 80);

    MUST(write_file("/proc/sys/net/ipv4/ip_forward", "0") == 0, "ip_forward");
    // Where br_netfilter is loaded (a Docker host), the bridge's own traffic
    // would go through the rules as well.
    write_file("/proc/sys/net/bridge/bridge-nf-call-iptables", "0");
    err = rules_add();
    MUST(err == 0, "the rules: %s", strerror(-err));

    err = link_move("br", ns_pid[B]);
    CHECK(err == -EINVAL, "moving the bridge to another namespace said %s", err == 0 ? "yes" : strerror(-err));
    tcp_case("bridge", A, "10.99.0.3", 80, c80, "10.99.0.2");
    int fd = dial(A, "10.98.0.2", 80, 300);
    CHECK(fd == -ETIMEDOUT, "off: connecting past a machine that does not forward said %s", fd >= 0 ? "yes" : strerror(-fd));
    if (fd >= 0)
        close(fd);
    MUST(write_file("/proc/sys/net/ipv4/ip_forward", "1") == 0, "ip_forward");
    tcp_case("masquerade", A, "10.98.0.2", 80, b80, "10.98.0.1");
    udp_case("masquerade, UDP", A, "10.98.0.2", 53, b53, "10.98.0.1");
    fd = dial(A, "10.98.0.2", 81, 300);
    CHECK(fd == -ETIMEDOUT, "drop: connecting to a dropped port said %s", fd >= 0 ? "yes" : strerror(-fd));
    if (fd >= 0)
        close(fd);
    tcp_case("not dropped", C, "10.98.0.2", 80, b80, "10.99.0.3");
    tcp_case("dnat", B, "10.98.0.1", 8099, a80, "10.98.0.2");
    udp_case("dnat, UDP", B, "10.98.0.1", 8053, a53, "10.98.0.2");

    tunnels();

    err = rules_remove();
    CHECK(err == 0, "removing the tables: %s", strerror(-err));
    tcp_case("removed", A, "10.98.0.2", 81, b81, "10.99.0.2");
    fd = dial(B, "10.98.0.1", 8099, 3000);
    CHECK(fd == -ECONNREFUSED, "removed: port 8099 said %s", fd >= 0 ? "yes" : strerror(-fd));

    for (int i = A; i < NS_COUNT; i++) {
        kill(ns_pid[i], SIGKILL);
        waitpid(ns_pid[i], NULL, 0);
    }
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
