// Multicast groups, joined and left by each of Linux's three sets of options:
// IP_ADD_MEMBERSHIP and IPV6_ADD_MEMBERSHIP, IPv4's with a source, and the
// MCAST_ ones, which Go's programs use. On the loopback interface, by its
// index: what is sent to the group comes in while a socket is a member, from
// the sources it takes, and not after. And the errors, as Linux 6.18 has them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "test_common.h"

static unsigned lo;

static int ran(int rc) {
    return rc < 0 ? -errno : rc;
}

static struct sockaddr_storage addr_of(int family, const char *text, int port) {
    struct sockaddr_storage s;
    memset(&s, 0, sizeof(s));
    s.ss_family = (sa_family_t) family;
    if (family == AF_INET) {
        struct sockaddr_in *in = (void *) &s;
        in->sin_port = htons((uint16_t) port);
        inet_pton(family, text, &in->sin_addr);
    } else {
        struct sockaddr_in6 *in6 = (void *) &s;
        in6->sin6_port = htons((uint16_t) port);
        inet_pton(family, text, &in6->sin6_addr);
        if (IN6_IS_ADDR_MULTICAST(&in6->sin6_addr))
            in6->sin6_scope_id = lo;
    }
    return s;
}

static int group_req(int s, int option, const char *group, unsigned ifindex) {
    int family = strchr(group, ':') ? AF_INET6 : AF_INET;
    struct group_req req;
    memset(&req, 0, sizeof(req));
    req.gr_interface = ifindex;
    req.gr_group = addr_of(family, group, 0);
    return ran(setsockopt(s, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, option, &req, sizeof(req)));
}

static int source_req(int s, int option, const char *group, const char *source) {
    int family = strchr(group, ':') ? AF_INET6 : AF_INET;
    struct group_source_req req;
    memset(&req, 0, sizeof(req));
    req.gsr_interface = lo;
    req.gsr_group = addr_of(family, group, 0);
    req.gsr_source = addr_of(family, source, 0);
    return ran(setsockopt(s, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, option, &req, sizeof(req)));
}

static int port_of(int s) {
    struct sockaddr_storage a;
    socklen_t len = sizeof(a);
    getsockname(s, (void *) &a, &len);
    return ntohs(a.ss_family == AF_INET ? ((struct sockaddr_in *) &a)->sin_port : ((struct sockaddr_in6 *) &a)->sin6_port);
}

// Whether a datagram to the group reaches `s`.
static int hears(int s, int from, const char *group) {
    int family = strchr(group, ':') ? AF_INET6 : AF_INET;
    struct sockaddr_storage to = addr_of(family, group, port_of(s));
    char buf[8];
    while (recv(s, buf, sizeof(buf), MSG_DONTWAIT) >= 0)
        ;
    int rc = ran((int) sendto(from, "hi", 2, 0, (void *) &to, family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6)));
    if (rc < 0)
        return rc;
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, 300) == 1 && recv(s, buf, sizeof(buf), 0) == 2;
}

static void ipv4(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0), from = socket(AF_INET, SOCK_DGRAM, 0), tcp = socket(AF_INET, SOCK_STREAM, 0), rc;
    struct sockaddr_storage any = addr_of(AF_INET, "0.0.0.0", 0), local = addr_of(AF_INET, "127.0.0.1", 0);
    test_check(bind(s, (void *) &any, sizeof(struct sockaddr_in)) == 0 && bind(from, (void *) &local, sizeof(struct sockaddr_in)) == 0, "bind");
    struct ip_mreqn out = {.imr_ifindex = (int) lo};
    rc = ran(setsockopt(from, IPPROTO_IP, IP_MULTICAST_IF, &out, sizeof(out)));
    test_check(rc == 0, "IP_MULTICAST_IF: %d", rc);

    // By index, the old way.
    struct ip_mreqn n = {.imr_ifindex = (int) lo};
    inet_pton(AF_INET, "239.7.7.1", &n.imr_multiaddr);
    rc = hears(s, from, "239.7.7.1");
    test_check(rc == 0, "no member yet: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &n, sizeof(n)));
    test_check(rc == 0, "IP_ADD_MEMBERSHIP by index: %d", rc);
    rc = hears(s, from, "239.7.7.1");
    test_check(rc == 1, "a member by index hears: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &n, sizeof(n)));
    test_check(rc == -EADDRINUSE, "a member twice: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &n, sizeof(n)));
    test_check(rc == 0, "IP_DROP_MEMBERSHIP: %d", rc);
    rc = hears(s, from, "239.7.7.1");
    test_check(rc == 0, "a member no longer: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &n, sizeof(n)));
    test_check(rc == -EADDRNOTAVAIL, "leaving twice: %d", rc);
    // By the interface's address, and with more bytes than it needs.
    struct { struct ip_mreq m; char more[24]; } m;
    memset(&m, 0, sizeof(m));
    inet_pton(AF_INET, "239.7.7.2", &m.m.imr_multiaddr);
    inet_pton(AF_INET, "127.0.0.1", &m.m.imr_interface);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof(m)));
    test_check(rc == 0, "IP_ADD_MEMBERSHIP by address: %d", rc);
    rc = hears(s, from, "239.7.7.2");
    test_check(rc == 1, "a member by address hears: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m.m, sizeof(m.m)));
    test_check(rc == 0, "and leaves: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, 7));
    test_check(rc == -EINVAL, "too short: %d", rc);
    rc = ran(setsockopt(tcp, IPPROTO_IP, IP_ADD_MEMBERSHIP, &n, sizeof(n)));
    test_check(rc == -EPROTO, "of a TCP socket: %d", rc);
    // (The newer option takes one, which never hears anything.)
    rc = group_req(tcp, MCAST_JOIN_GROUP, "239.7.7.9", lo);
    test_check(rc == 0, "MCAST_JOIN_GROUP of a TCP socket: %d", rc);
    rc = group_req(tcp, MCAST_JOIN_GROUP, "239.7.7.9", lo);
    test_check(rc == -EADDRINUSE, "and again: %d", rc);
    rc = group_req(tcp, MCAST_LEAVE_GROUP, "239.7.7.9", lo);
    test_check(rc == 0, "it leaves: %d", rc);
    rc = group_req(tcp, MCAST_LEAVE_GROUP, "239.7.7.9", lo);
    test_check(rc == -EADDRNOTAVAIL, "and again: %d", rc);

    // Go's way.
    rc = group_req(s, MCAST_JOIN_GROUP, "239.7.7.3", lo);
    test_check(rc == 0, "MCAST_JOIN_GROUP: %d", rc);
    rc = hears(s, from, "239.7.7.3");
    test_check(rc == 1, "a member by MCAST_JOIN_GROUP hears: %d", rc);
    rc = group_req(s, MCAST_LEAVE_GROUP, "239.7.7.3", lo);
    test_check(rc == 0, "MCAST_LEAVE_GROUP: %d", rc);
    rc = hears(s, from, "239.7.7.3");
    test_check(rc == 0, "and hears no more: %d", rc);
    rc = group_req(s, MCAST_JOIN_GROUP, "10.1.1.1", lo);
    test_check(rc == -EINVAL, "no group's address: %d", rc);
    rc = group_req(s, MCAST_JOIN_GROUP, "239.7.7.3", 7777);
    test_check(rc == -ENODEV, "no interface's index: %d", rc);
    struct group_req six = {.gr_interface = lo, .gr_group = addr_of(AF_INET6, "ff02::7", 0)};
    rc = ran(setsockopt(s, IPPROTO_IP, MCAST_JOIN_GROUP, &six, sizeof(six)));
    test_check(rc == -EINVAL, "an IPv6 group of IPv4: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, MCAST_JOIN_GROUP, &six, sizeof(six) - 1));
    test_check(rc == -EINVAL, "a short struct group_req: %d", rc);

    // One source only.
    rc = source_req(s, MCAST_JOIN_SOURCE_GROUP, "239.7.7.4", "127.0.0.9");
    test_check(rc == 0, "MCAST_JOIN_SOURCE_GROUP: %d", rc);
    rc = hears(s, from, "239.7.7.4");
    test_check(rc == 0, "from another source: %d", rc);
    rc = source_req(s, MCAST_JOIN_SOURCE_GROUP, "239.7.7.4", "127.0.0.1");
    test_check(rc == 0, "a second source: %d", rc);
    rc = hears(s, from, "239.7.7.4");
    test_check(rc == 1, "from its source: %d", rc);
    rc = source_req(s, MCAST_LEAVE_SOURCE_GROUP, "239.7.7.4", "127.0.0.1");
    test_check(rc == 0, "MCAST_LEAVE_SOURCE_GROUP: %d", rc);
    rc = hears(s, from, "239.7.7.4");
    test_check(rc == 0, "the source left: %d", rc);
    struct ip_mreq_source one;
    memset(&one, 0, sizeof(one));
    inet_pton(AF_INET, "239.7.7.5", &one.imr_multiaddr);
    inet_pton(AF_INET, "127.0.0.1", &one.imr_interface);
    inet_pton(AF_INET, "127.0.0.1", &one.imr_sourceaddr);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP, &one, sizeof(one)));
    test_check(rc == 0, "IP_ADD_SOURCE_MEMBERSHIP: %d", rc);
    rc = hears(s, from, "239.7.7.5");
    test_check(rc == 1, "from IPv4's source: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IP, IP_DROP_SOURCE_MEMBERSHIP, &one, sizeof(one)));
    test_check(rc == 0, "IP_DROP_SOURCE_MEMBERSHIP: %d", rc);

    // All sources but one.
    test_check(group_req(s, MCAST_JOIN_GROUP, "239.7.7.6", lo) == 0, "a member again");
    rc = source_req(s, MCAST_BLOCK_SOURCE, "239.7.7.6", "127.0.0.1");
    test_check(rc == 0, "MCAST_BLOCK_SOURCE: %d", rc);
    rc = hears(s, from, "239.7.7.6");
    // (macOS and iOS keep the block and let the datagram in all the same.)
    if (rc == 1 && access("/proc/ish", F_OK) == 0)
        printf("the host lets a blocked source in\n");
    else
        test_check(rc == 0, "from a blocked source: %d", rc);
    rc = source_req(s, MCAST_UNBLOCK_SOURCE, "239.7.7.6", "127.0.0.1");
    test_check(rc == 0, "MCAST_UNBLOCK_SOURCE: %d", rc);
    rc = hears(s, from, "239.7.7.6");
    test_check(rc == 1, "and once it is let in: %d", rc);
    close(s), close(from), close(tcp);
}

static void ipv6(void) {
    int s = socket(AF_INET6, SOCK_DGRAM, 0), from = socket(AF_INET6, SOCK_DGRAM, 0), rc;
    if (s < 0 || from < 0) {
        printf("no IPv6: %s\n", strerror(errno));
        return;
    }
    struct sockaddr_storage any = addr_of(AF_INET6, "::", 0);
    test_check(bind(s, (void *) &any, sizeof(struct sockaddr_in6)) == 0, "bind");
    rc = ran(setsockopt(from, IPPROTO_IPV6, IPV6_MULTICAST_IF, &lo, sizeof(lo)));
    test_check(rc == 0, "IPV6_MULTICAST_IF: %d", rc);
    struct ipv6_mreq m = {.ipv6mr_interface = lo};
    inet_pton(AF_INET6, "ff01::7:1", &m.ipv6mr_multiaddr);
    rc = ran(setsockopt(s, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &m, sizeof(m)));
    test_check(rc == 0, "IPV6_ADD_MEMBERSHIP: %d", rc);
    rc = hears(s, from, "ff01::7:1");
    int reachable = rc >= 0;    // (a loopback without a multicast route)
    test_check(rc == 1 || !reachable, "an IPv6 member hears: %d", rc);
    rc = ran(setsockopt(s, IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP, &m, sizeof(m)));
    test_check(rc == 0, "IPV6_DROP_MEMBERSHIP: %d", rc);
    rc = group_req(s, MCAST_JOIN_GROUP, "ff01::7:2", lo);
    test_check(rc == 0, "MCAST_JOIN_GROUP of IPv6: %d", rc);
    rc = hears(s, from, "ff01::7:2");
    test_check(rc == 1 || !reachable, "and hears: %d", rc);
    rc = group_req(s, MCAST_LEAVE_GROUP, "ff01::7:2", lo);
    test_check(rc == 0, "MCAST_LEAVE_GROUP of IPv6: %d", rc);
    rc = group_req(s, MCAST_LEAVE_GROUP, "ff01::7:2", lo);
    test_check(rc == -EADDRNOTAVAIL, "leaving twice: %d", rc);
    rc = group_req(s, MCAST_JOIN_GROUP, "ff01::7:2", 7777);
    test_check(rc == -ENODEV, "no interface's index: %d", rc);
    rc = source_req(s, MCAST_JOIN_SOURCE_GROUP, "ff01::7:3", "::1");
    test_check(rc == 0, "MCAST_JOIN_SOURCE_GROUP of IPv6: %d", rc);
    rc = source_req(s, MCAST_LEAVE_SOURCE_GROUP, "ff01::7:3", "::1");
    test_check(rc == 0, "MCAST_LEAVE_SOURCE_GROUP of IPv6: %d", rc);
    printf("IPv6 multicast on the loopback %s\n", reachable ? "goes round" : "has no route");
    close(s), close(from);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    lo = if_nametoindex("lo");
    test_check(lo != 0, "lo has an index");
    ipv4();
    ipv6();
    return finish_suite("multicast_groups");
}
