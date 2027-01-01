// Multicast in a private network: who is in which group, and what reaches whom across
// a bridge, which is how Avahi and a cluster's programs find each other in containers.
//
// "R" has a bridge with 10.99.0.1; A (10.99.0.2) and C (10.99.0.3) are on it; B is on
// a veth of its own (10.98.0.2). Everything is one process with a socket in each
// namespace. As an ordinary user it runs in a user namespace.
//
//   joining      what the options say: no such link or route, twice, not a member
//   hearing      every member of a group on the bridge has a copy, several sockets of one
//                namespace too, and the sender's own when it listens; one that is not on
//                the bridge has none
//   loop, ttl    IP_MULTICAST_LOOP 0 keeps it from the sender's own namespace; its time to
//                live is 1 unless IP_MULTICAST_TTL says more
//   strangers    a socket that has joined nothing hears what its namespace hears, unless
//                IP_MULTICAST_ALL is off; with no member in the namespace it hears nothing
//   sources      a member that takes one source, or refuses one
//   told         IP_PKTINFO says the group and the link; /proc/net/igmp the members
//   IPv6         the same, with ff02::fb and a link's index
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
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

#define NAME "net_multicast"
static int failures;

#define CHECK(cond, ...) do { int e_ = errno; int ok_ = !!(cond); e_ = ok_ ? 0 : errno; if (!ok_) failures++; \
    printf(ok_ ? "ok    " : "FAIL  "); printf(__VA_ARGS__); if (!ok_) printf(" (errno %d: %s)", e_, strerror(e_)); printf("\n"); fflush(stdout); } while (0)
#define MUST(cond, ...) do { if (!(cond)) { printf(NAME ": FAIL: " __VA_ARGS__); printf(" (errno %d: %s)\n", errno, strerror(errno)); fflush(stdout); exit(1); } } while (0)

#ifndef IP_MULTICAST_ALL
#define IP_MULTICAST_ALL 49
#endif
#ifndef VETH_INFO_PEER
#define VETH_INFO_PEER 1
#endif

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

static int addr_add6(const char *name, const char *ip) {
    struct req r;
    req_init(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifaddrmsg));
    struct ifaddrmsg *msg = req_body(&r);
    msg->ifa_family = AF_INET6;
    msg->ifa_prefixlen = 64;
    msg->ifa_flags = IFA_F_NODAD;
    msg->ifa_index = if_nametoindex(name);
    struct in6_addr a;
    inet_pton(AF_INET6, ip, &a);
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


#define PORT 5353
#define GROUP "224.0.0.251"
#define OTHER "239.1.2.3"

static struct sockaddr_in at(const char *ip, uint16_t port) {
    struct sockaddr_in s = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &s.sin_addr);
    return s;
}
static int opt(int fd, int level, int name, int value) { return setsockopt(fd, level, name, &value, sizeof(value)); }

static int sock_in(int ns, int family) {
    enter(ns);
    int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    enter(R);
    MUST(fd >= 0, "socket");
    return fd;
}
// One that hears `port` there, with others.
static int hearer(int ns, const char *ip) {
    int fd = sock_in(ns, AF_INET);
    opt(fd, SOL_SOCKET, SO_REUSEADDR, 1);
    struct sockaddr_in s = at(ip, PORT);
    MUST(bind(fd, (struct sockaddr *) &s, sizeof(s)) == 0, "bind %s", ip);
    return fd;
}
static int member(int fd, int what, const char *group, const char *by, int index) {
    struct ip_mreqn m = {.imr_ifindex = index};
    inet_pton(AF_INET, group, &m.imr_multiaddr);
    if (by != NULL)
        inet_pton(AF_INET, by, &m.imr_address);
    return setsockopt(fd, IPPROTO_IP, what, &m, sizeof(m)) == 0 ? 0 : errno;
}
static int member_source(int fd, int what, const char *group, const char *by, const char *source) {
    struct ip_mreq_source m = {0};
    inet_pton(AF_INET, group, &m.imr_multiaddr);
    inet_pton(AF_INET, by, &m.imr_interface);
    inet_pton(AF_INET, source, &m.imr_sourceaddr);
    return setsockopt(fd, IPPROTO_IP, what, &m, sizeof(m)) == 0 ? 0 : errno;
}
static int member6(int fd, int what, const char *group, int index) {
    struct ipv6_mreq m = {.ipv6mr_interface = (unsigned) index};
    inet_pton(AF_INET6, group, &m.ipv6mr_multiaddr);
    return setsockopt(fd, IPPROTO_IPV6, what, &m, sizeof(m)) == 0 ? 0 : errno;
}
static int member_req(int fd, int what, const char *group, int index) {
    struct group_req m = {.gr_interface = (unsigned) index};
    struct sockaddr_in g = at(group, 0);
    memcpy(&m.gr_group, &g, sizeof(g));
    return setsockopt(fd, IPPROTO_IP, what, &m, sizeof(m)) == 0 ? 0 : errno;
}
static int say(int fd, const char *group, const char *text) {
    struct sockaddr_in s = at(group, PORT);
    return sendto(fd, text, strlen(text), 0, (struct sockaddr *) &s, sizeof(s)) == (ssize_t) strlen(text) ? 0 : errno;
}
// What one has heard: "text from" for each, or "-".
static const char *heard(int fd, int wait) {
    static char all[4][256];
    static int turn;
    char *out = all[turn++ % 4];
    strcpy(out, "");
    for (;;) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        if (poll(&p, 1, out[0] == '\0' ? wait : 30) <= 0)
            break;
        char text[64] = "", name[INET6_ADDRSTRLEN] = "?";
        struct sockaddr_storage from;
        socklen_t len = sizeof(from);
        ssize_t n = recvfrom(fd, text, sizeof(text) - 1, 0, (struct sockaddr *) &from, &len);
        if (n < 0)
            break;
        if (from.ss_family == AF_INET)
            inet_ntop(AF_INET, &((struct sockaddr_in *) &from)->sin_addr, name, sizeof(name));
        else
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *) &from)->sin6_addr, name, sizeof(name));
        snprintf(out + strlen(out), 256 - strlen(out), "%s%s %s", out[0] != '\0' ? ", " : "", text, name);
    }
    return out[0] != '\0' ? out : "-";
}
#define HEARS(fd, want, what) do { const char *got_ = heard(fd, strcmp(want, "-") == 0 ? 60 : 1000); CHECK(strcmp(got_, want) == 0, "%s: %s", what, got_); } while (0)

// The members /proc/net/igmp gives a group there.
static int users(int ns, const char *group) {
    enter(ns);
    FILE *f = fopen("/proc/thread-self/net/igmp", "r");
    enter(R);
    char line[256];
    int found = 0;
    uint32_t want;
    inet_pton(AF_INET, group, &want);
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        unsigned addr;
        int n;
        if (line[0] == '\t' && sscanf(line, " %x %d", &addr, &n) == 2 && addr == want)
            found = n;
    }
    if (f != NULL)
        fclose(f);
    return found;
}

static void joining(int index) {
    enter(B);
    int fd = sock_in(B, AF_INET);
    enter(R);
    (void) index;
    // (B has its link, and no default route yet.)
    CHECK(member(fd, IP_ADD_MEMBERSHIP, OTHER, NULL, 0) == ENODEV, "no way to a group, no membership");
    close(fd);

    fd = sock_in(A, AF_INET);
    CHECK(member(fd, IP_ADD_MEMBERSHIP, OTHER, NULL, 0) == 0, "joined by the route");
    CHECK(users(A, OTHER) == 1, "/proc/net/igmp: %d", users(A, OTHER));
    CHECK(member(fd, IP_ADD_MEMBERSHIP, OTHER, NULL, 0) == EADDRINUSE, "once");
    CHECK(member(fd, IP_ADD_MEMBERSHIP, OTHER, "10.99.0.2", 0) == EADDRINUSE, "the link's address is the same link");
    int two = sock_in(A, AF_INET);
    CHECK(member(two, IP_ADD_MEMBERSHIP, OTHER, "10.99.0.2", 0) == 0, "another socket, by address");
    CHECK(users(A, OTHER) == 2, "/proc/net/igmp: %d", users(A, OTHER));
    close(two);
    CHECK(users(A, OTHER) == 1, "closed, it is out: %d", users(A, OTHER));
    CHECK(member(fd, IP_DROP_MEMBERSHIP, OTHER, NULL, 0) == 0, "out");
    CHECK(member(fd, IP_DROP_MEMBERSHIP, OTHER, NULL, 0) == EADDRNOTAVAIL, "not in it any more");
    CHECK(users(A, OTHER) == 0, "/proc/net/igmp: %d", users(A, OTHER));
    CHECK(member(fd, IP_ADD_MEMBERSHIP, "10.1.2.3", NULL, 0) == EINVAL, "no group");
    CHECK(member(fd, IP_ADD_MEMBERSHIP, OTHER, "10.50.0.1", 0) == ENODEV, "nobody's address");
    CHECK(member(fd, IP_ADD_MEMBERSHIP, OTHER, NULL, 999) == ENODEV, "no such link");
    CHECK(member(fd, IP_DROP_MEMBERSHIP, OTHER, NULL, 999) == EADDRNOTAVAIL, "nor to leave by");
    CHECK(member_req(fd, MCAST_JOIN_GROUP, OTHER, index) == 0, "MCAST_JOIN_GROUP (%s)", strerror(errno));
    CHECK(member_req(fd, MCAST_JOIN_GROUP, OTHER, index) == EADDRINUSE, "once");
    CHECK(member_req(fd, MCAST_LEAVE_GROUP, OTHER, index) == 0, "MCAST_LEAVE_GROUP");
    CHECK(member_source(fd, IP_ADD_SOURCE_MEMBERSHIP, OTHER, "10.99.0.2", "10.99.0.3") == 0, "one source");
    CHECK(member_source(fd, IP_ADD_SOURCE_MEMBERSHIP, OTHER, "10.99.0.2", "10.99.0.3") == EADDRNOTAVAIL, "once");
    CHECK(member_source(fd, IP_ADD_SOURCE_MEMBERSHIP, OTHER, "10.99.0.2", "10.99.0.1") == 0, "and another");
    CHECK(users(A, OTHER) == 1, "is one member: %d", users(A, OTHER));
    CHECK(member_source(fd, IP_BLOCK_SOURCE, OTHER, "10.99.0.2", "10.99.0.1") == EINVAL, "which refuses none");
    CHECK(member_source(fd, IP_DROP_SOURCE_MEMBERSHIP, OTHER, "10.99.0.2", "10.99.0.3") == 0, "the first again");
    CHECK(member_source(fd, IP_DROP_SOURCE_MEMBERSHIP, OTHER, "10.99.0.2", "10.99.0.1") == 0, "and the last");
    CHECK(users(A, OTHER) == 0, "is out: %d", users(A, OTHER));
    close(fd);

    fd = sock_in(A, AF_INET6);
    CHECK(member6(fd, IPV6_JOIN_GROUP, "ff02::fb", index) == 0, "IPv6, by index");
    CHECK(member6(fd, IPV6_JOIN_GROUP, "ff02::fb", index) == EADDRINUSE, "once");
    CHECK(member6(fd, IPV6_LEAVE_GROUP, "ff02::fb", index) == 0, "out");
    CHECK(member6(fd, IPV6_LEAVE_GROUP, "ff02::fb", index) == EADDRNOTAVAIL, "not in it any more");
    CHECK(member6(fd, IPV6_JOIN_GROUP, "fd00::1", index) == EINVAL, "no group");
    CHECK(member6(fd, IPV6_JOIN_GROUP, "ff02::fb", 999) == ENODEV, "no such link");
    close(fd);
}

static void hearing(void) {
    int a1 = hearer(A, "0.0.0.0"), a2 = hearer(A, GROUP), c = hearer(C, "0.0.0.0"), b = hearer(B, "0.0.0.0");
    int r = sock_in(R, AF_INET), rc = sock_in(C, AF_INET);
    CHECK(member(a1, IP_ADD_MEMBERSHIP, GROUP, NULL, 0) == 0 && member(a2, IP_ADD_MEMBERSHIP, GROUP, NULL, 0) == 0 &&
        member(c, IP_ADD_MEMBERSHIP, GROUP, NULL, 0) == 0 && member(b, IP_ADD_MEMBERSHIP, GROUP, "10.98.0.2", 0) == 0, "members in A, B and C");
    struct in_addr by;
    inet_pton(AF_INET, "10.99.0.1", &by);
    CHECK(setsockopt(r, IPPROTO_IP, IP_MULTICAST_IF, &by, sizeof(by)) == 0, "R sends by its bridge");
    CHECK(say(r, GROUP, "one") == 0, "sent");
    HEARS(a1, "one 10.99.0.1", "A's first");
    HEARS(a2, "one 10.99.0.1", "A's second");
    HEARS(c, "one 10.99.0.1", "C's");
    HEARS(b, "-", "B's, on another link");

    CHECK(say(a1, GROUP, "two") == 0, "A sends");
    HEARS(c, "two 10.99.0.2", "C's");
    HEARS(a1, "two 10.99.0.2", "its own");
    HEARS(a2, "two 10.99.0.2", "its neighbour");
    CHECK(opt(a1, IPPROTO_IP, IP_MULTICAST_LOOP, 0) == 0 && say(a1, GROUP, "three") == 0, "with IP_MULTICAST_LOOP 0");
    HEARS(c, "three 10.99.0.2", "C's");
    HEARS(a1, "-", "its own");
    HEARS(a2, "-", "its neighbour");

    // Connected, as some senders are.
    struct sockaddr_in g = at(GROUP, PORT);
    CHECK(connect(rc, (struct sockaddr *) &g, sizeof(g)) == 0 && send(rc, "four", 4, 0) == 4, "C sends by a connected socket");
    HEARS(a1, "four 10.99.0.3", "A's first");
    HEARS(c, "four 10.99.0.3", "C's");
    HEARS(a2, "four 10.99.0.3", "A's second");

    // Not a member, in a namespace that has one.
    int stranger = hearer(A, "0.0.0.0");
    CHECK(say(r, GROUP, "five") == 0, "R sends, with one in A that joined nothing");
    HEARS(stranger, "five 10.99.0.1", "it hears");
    CHECK(opt(stranger, IPPROTO_IP, IP_MULTICAST_ALL, 0) == 0 && say(r, GROUP, "six") == 0, "with IP_MULTICAST_ALL 0");
    HEARS(stranger, "-", "it does not");
    heard(a1, 1000), heard(a2, 1000), heard(c, 1000);
    CHECK(say(r, OTHER, "seven") == 0, "to a group nobody is in");
    HEARS(a1, "-", "A");
    HEARS(c, "-", "C");
    CHECK(member(a1, IP_DROP_MEMBERSHIP, GROUP, NULL, 0) == 0 && member(a2, IP_DROP_MEMBERSHIP, GROUP, NULL, 0) == 0 && say(r, GROUP, "eight") == 0, "A's have left");
    HEARS(c, "eight 10.99.0.1", "C hears");
    HEARS(a1, "-", "A does not");

    // What it was sent to, by which link, and how far it may go.
    CHECK(opt(c, IPPROTO_IP, IP_PKTINFO, 1) == 0 && opt(c, IPPROTO_IP, IP_RECVTTL, 1) == 0, "C asks");
    for (int ttl = 1; ttl <= 255; ttl += 254) {
        if (ttl != 1)
            CHECK(opt(r, IPPROTO_IP, IP_MULTICAST_TTL, ttl) == 0, "IP_MULTICAST_TTL");
        say(r, GROUP, "nine");
        char text[16], control[256];
        struct iovec iov = {text, sizeof(text)};
        struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
        struct pollfd p = {.fd = c, .events = POLLIN};
        poll(&p, 1, 1000);
        ssize_t n = recvmsg(c, &m, MSG_DONTWAIT);
        int seen = -1, link = -1;
        char to[INET_ADDRSTRLEN] = "?";
        for (struct cmsghdr *h = n < 0 ? NULL : CMSG_FIRSTHDR(&m); h != NULL; h = CMSG_NXTHDR(&m, h)) {
            if (h->cmsg_type == IP_TTL)
                memcpy(&seen, CMSG_DATA(h), sizeof(seen));
            if (h->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo info;
                memcpy(&info, CMSG_DATA(h), sizeof(info));
                link = info.ipi_ifindex;
                inet_ntop(AF_INET, &info.ipi_addr, to, sizeof(to));
            }
        }
        enter(C);
        int want = (int) if_nametoindex("eth0");
        enter(R);
        CHECK(n == 4 && seen == ttl, "its time to live: %d", seen);
        CHECK(strcmp(to, GROUP) == 0 && link == want, "to %s by link %d of %d", to, link, want);
    }
    close(a1), close(a2), close(b), close(c), close(stranger), close(r), close(rc);
}

static void sources(void) {
    int one = hearer(A, "0.0.0.0"), not = hearer(A, "0.0.0.0"), r = sock_in(R, AF_INET), c = sock_in(C, AF_INET);
    struct in_addr by;
    inet_pton(AF_INET, "10.99.0.1", &by);
    setsockopt(r, IPPROTO_IP, IP_MULTICAST_IF, &by, sizeof(by));
    CHECK(member_source(one, IP_ADD_SOURCE_MEMBERSHIP, OTHER, "10.99.0.2", "10.99.0.3") == 0, "one takes C's alone");
    CHECK(member(not, IP_ADD_MEMBERSHIP, OTHER, NULL, 0) == 0 &&
        member_source(not, IP_BLOCK_SOURCE, OTHER, "10.99.0.2", "10.99.0.3") == 0, "another all but C's");
    say(r, OTHER, "R's");
    say(c, OTHER, "C's");
    HEARS(one, "C's 10.99.0.3", "the one");
    HEARS(not, "R's 10.99.0.1", "the other");
    CHECK(member_source(not, IP_UNBLOCK_SOURCE, OTHER, "10.99.0.2", "10.99.0.3") == 0, "which takes them again");
    say(c, OTHER, "again");
    HEARS(not, "again 10.99.0.3", "the other");
    close(one), close(not), close(r), close(c);
}

static int hearer6(int ns, int *index) {
    int fd = sock_in(ns, AF_INET6);
    opt(fd, SOL_SOCKET, SO_REUSEADDR, 1);
    opt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    struct sockaddr_in6 s = {.sin6_family = AF_INET6, .sin6_port = htons(PORT)};
    MUST(bind(fd, (struct sockaddr *) &s, sizeof(s)) == 0, "bind ::");
    enter(ns);
    *index = (int) if_nametoindex(ns == R ? "br0" : "eth0");
    enter(R);
    return fd;
}
static void ipv6(void) {
    int ia, ic, ir, a1 = hearer6(A, &ia), a2 = hearer6(A, &ia), c = hearer6(C, &ic), r = hearer6(R, &ir);
    CHECK(member6(a1, IPV6_JOIN_GROUP, "ff02::fb", ia) == 0 && member6(a2, IPV6_JOIN_GROUP, "ff02::fb", ia) == 0 &&
        member6(c, IPV6_JOIN_GROUP, "ff02::fb", ic) == 0, "IPv6 members in A and C");
    struct sockaddr_in6 s = {.sin6_family = AF_INET6, .sin6_port = htons(PORT), .sin6_scope_id = (unsigned) ir};
    inet_pton(AF_INET6, "ff02::fb", &s.sin6_addr);
    CHECK(sendto(r, "six", 3, 0, (struct sockaddr *) &s, sizeof(s)) == 3, "R sends by its scope");
    const char *at_a1 = heard(a1, 1000), *at_a2 = heard(a2, 1000), *at_c = heard(c, 1000);
    CHECK(strncmp(at_a1, "six ", 4) == 0 && strcmp(at_a1, at_a2) == 0 && strcmp(at_a1, at_c) == 0, "they hear: %s; %s; %s", at_a1, at_a2, at_c);
    HEARS(r, "-", "R, which is in no group");
    s.sin6_scope_id = 0;
    CHECK(opt(a1, IPPROTO_IPV6, IPV6_MULTICAST_IF, ia) == 0 && sendto(a1, "sev", 3, 0, (struct sockaddr *) &s, sizeof(s)) == 3, "A by IPV6_MULTICAST_IF");
    at_c = heard(c, 1000), at_a2 = heard(a2, 1000);
    CHECK(strncmp(at_c, "sev ", 4) == 0 && strcmp(at_c, at_a2) == 0, "C and A's other: %s; %s", at_c, at_a2);
    close(a1), close(a2), close(c), close(r);
}

int main(void) {
    alarm(60);
    if (geteuid() != 0 ? unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0 : unshare(CLONE_NEWNET) != 0) {
        printf(NAME ": SKIP no network namespace (%s)\n", strerror(errno));
        return 77;
    }
    MUST((ns_fd[R] = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC)) >= 0, "the router's");
    for (int ns = A; ns < NS_COUNT; ns++)
        ns_make(ns);
    MUST(link_up("lo") == 0 && link_add_kind("br0", "bridge") == 0 && link_up("br0") == 0 &&
        addr_add("br0", "10.99.0.1", 24) == 0 && addr_add6("br0", "fd00:99::1") == 0, "the bridge");
    static const char *const end[] = {[A] = "va", [B] = "vb", [C] = "vc"}, *const address[] = {[A] = "10.99.0.2", [B] = "10.98.0.2", [C] = "10.99.0.3"},
        *const address6[] = {[A] = "fd00:99::2", [B] = "fd00:98::2", [C] = "fd00:99::3"};
    int index = 0;
    for (int ns = A; ns < NS_COUNT; ns++) {
        MUST(veth_add(end[ns], "eth0", ns_pid[ns]) == 0, "a veth");
        MUST(ns == B ? addr_add(end[ns], "10.98.0.1", 24) == 0 : link_master(end[ns], "br0") == 0, "its end here");
        MUST(link_up(end[ns]) == 0, "up");
        enter(ns);
        MUST(link_up("lo") == 0 && link_up("eth0") == 0 && addr_add("eth0", address[ns], 24) == 0 &&
            addr_add6("eth0", address6[ns]) == 0, "its end there");
        if (ns != B)
            MUST(default_route("10.99.0.1") == 0, "its way out");
        if (ns == A)
            index = (int) if_nametoindex("eth0");
        enter(R);
    }
    // (A port of a Linux bridge forwards when its link is seen up.)
    usleep(300000);
    joining(index);
    hearing();
    sources();
    ipv6();
    for (int ns = A; ns < NS_COUNT; ns++) {
        kill(ns_pid[ns], SIGKILL);
        waitpid(ns_pid[ns], NULL, 0);
    }
    printf(NAME ": %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
