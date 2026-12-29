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
//   removed      without the tables B sees A's own address, and port 8099 is
//                refused
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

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
    msg->ifa_family = AF_INET;
    msg->ifa_prefixlen = (uint8_t) prefix;
    msg->ifa_index = if_nametoindex(name);
    struct in_addr a;
    inet_pton(AF_INET, ip, &a);
    attr_add(&r, IFA_LOCAL, &a, sizeof(a));
    attr_add(&r, IFA_ADDRESS, &a, sizeof(a));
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

static int default_route(const char *via) {
    struct req r;
    req_init(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct rtmsg));
    struct rtmsg *msg = req_body(&r);
    msg->rtm_family = AF_INET;
    msg->rtm_table = RT_TABLE_MAIN;
    msg->rtm_protocol = RTPROT_STATIC;
    msg->rtm_scope = RT_SCOPE_UNIVERSE;
    msg->rtm_type = RTN_UNICAST;
    struct in_addr a;
    inet_pton(AF_INET, via, &a);
    attr_add(&r, RTA_GATEWAY, &a, sizeof(a));
    return nl_call(&r);
}

// ---- a little nftables ------------------------------------------------------

static char batch[16384];
static size_t batch_len;
static struct nlmsghdr *batch_msg;

static void msg_begin(int type, int flags, int family, int res_id) {
    batch_msg = (struct nlmsghdr *) (batch + batch_len);
    memset(batch_msg, 0, 256);
    batch_msg->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    batch_msg->nlmsg_type = (uint16_t) type;
    batch_msg->nlmsg_flags = (uint16_t) (NLM_F_REQUEST | flags);
    batch_msg->nlmsg_seq = 7;
    struct nfgenmsg *g = NLMSG_DATA(batch_msg);
    g->nfgen_family = (uint8_t) family;
    g->res_id = htons((uint16_t) res_id);
}

static void msg_end(void) { batch_len += NLMSG_ALIGN(batch_msg->nlmsg_len); }

static struct nlattr *put(int type, const void *data, size_t len) {
    struct nlattr *a = (struct nlattr *) ((char *) batch_msg + NLMSG_ALIGN(batch_msg->nlmsg_len));
    memset(a, 0, NLA_ALIGN(NLA_HDRLEN + len));
    a->nla_type = (uint16_t) type;
    a->nla_len = (uint16_t) (NLA_HDRLEN + len);
    if (len != 0)
        memcpy((char *) a + NLA_HDRLEN, data, len);
    batch_msg->nlmsg_len = NLMSG_ALIGN(batch_msg->nlmsg_len) + NLA_ALIGN(a->nla_len);
    return a;
}

static struct nlattr *nest(int type) { return put(type | NLA_F_NESTED, NULL, 0); }
static void nest_end(struct nlattr *a) {
    a->nla_len = (uint16_t) ((char *) batch_msg + batch_msg->nlmsg_len - (char *) a);
}
static void put_str(int type, const char *s) { put(type, s, strlen(s) + 1); }
static void put_u32(int type, uint32_t v) { v = htonl(v); put(type, &v, sizeof(v)); }

static void batch_start(void) {
    batch_len = 0;
    msg_begin(NFNL_MSG_BATCH_BEGIN, 0, AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
    msg_end();
}

// The first error of the batch, or 0.
static int batch_send(void) {
    msg_begin(NFT_MSG_GETGEN | NFNL_SUBSYS_NFTABLES << 8, 0, AF_UNSPEC, 0);
    batch_msg->nlmsg_type = NFNL_MSG_BATCH_END;
    ((struct nfgenmsg *) NLMSG_DATA(batch_msg))->res_id = htons(NFNL_SUBSYS_NFTABLES);
    msg_end();
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return -errno;
    int err = 0;
    if (send(fd, batch, batch_len, 0) < 0)
        err = -errno;
    char buf[8192];
    ssize_t n;
    while (err == 0 && (n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK(h, (unsigned) n); h = NLMSG_NEXT(h, n))
            if (h->nlmsg_type == NLMSG_ERROR && err == 0)
                err = ((struct nlmsgerr *) NLMSG_DATA(h))->error;
    close(fd);
    return err;
}

static void nft_table(int msg, const char *table) {
    msg_begin(msg | NFNL_SUBSYS_NFTABLES << 8, (msg == NFT_MSG_NEWTABLE ? NLM_F_CREATE : 0) | NLM_F_ACK, NFPROTO_IPV4, 0);
    put_str(NFTA_TABLE_NAME, table);
    msg_end();
}

static void nft_chain(const char *table, const char *chain, const char *type, int hook, int prio) {
    msg_begin(NFT_MSG_NEWCHAIN | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, 0);
    put_str(NFTA_CHAIN_TABLE, table);
    put_str(NFTA_CHAIN_NAME, chain);
    struct nlattr *h = nest(NFTA_CHAIN_HOOK);
    put_u32(NFTA_HOOK_HOOKNUM, (uint32_t) hook);
    put_u32(NFTA_HOOK_PRIORITY, (uint32_t) prio);
    nest_end(h);
    put_str(NFTA_CHAIN_TYPE, type);
    msg_end();
}

static struct nlattr *rule_list;
static void rule_begin(const char *table, const char *chain) {
    msg_begin(NFT_MSG_NEWRULE | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, NFPROTO_IPV4, 0);
    put_str(NFTA_RULE_TABLE, table);
    put_str(NFTA_RULE_CHAIN, chain);
    rule_list = nest(NFTA_RULE_EXPRESSIONS);
}
static void rule_end(void) { nest_end(rule_list); msg_end(); }

static struct nlattr *expr_elem;
static struct nlattr *expr(const char *name) {
    expr_elem = nest(NFTA_LIST_ELEM);
    put_str(NFTA_EXPR_NAME, name);
    return nest(NFTA_EXPR_DATA);
}
static void expr_end(struct nlattr *e) { nest_end(e); nest_end(expr_elem); }

static void cmp_eq(const void *value, size_t len) {
    struct nlattr *e = expr("cmp");
    put_u32(NFTA_CMP_SREG, NFT_REG_1);
    put_u32(NFTA_CMP_OP, NFT_CMP_EQ);
    struct nlattr *d = nest(NFTA_CMP_DATA);
    put(NFTA_DATA_VALUE, value, len);
    nest_end(d);
    expr_end(e);
}

static void load_payload(int base, uint32_t offset, uint32_t len) {
    struct nlattr *e = expr("payload");
    put_u32(NFTA_PAYLOAD_DREG, NFT_REG_1);
    put_u32(NFTA_PAYLOAD_BASE, (uint32_t) base);
    put_u32(NFTA_PAYLOAD_OFFSET, offset);
    put_u32(NFTA_PAYLOAD_LEN, len);
    expr_end(e);
}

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
    struct nlattr *e = expr("immediate");
    put_u32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
    struct nlattr *d = nest(NFTA_IMMEDIATE_DATA);
    struct nlattr *v = nest(NFTA_DATA_VERDICT);
    put_u32(NFTA_VERDICT_CODE, NF_DROP);
    nest_end(v);
    nest_end(d);
    expr_end(e);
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
