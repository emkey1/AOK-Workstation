// The tables of /proc/<pid>/net beside the lists of sockets (fs/proc/net.c): the
// addresses, routes and groups of a network, and its counters.
//
// `ns` is the network they are about, NULL for the initial one, which is the
// host's (kernel/net_ns.h). Shapes and headers are Linux 6.18's, but that the
// counters are the ones 5.10 has. A counter with no source here reads 0.
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#if defined(__APPLE__)
#include <net/if_dl.h>
#include <sys/sysctl.h>
#endif
#include "fs/fd.h"
#include "fs/net_route.h"
#include "fs/net_vif.h"
#include "fs/proc.h"
#include "fs/proc/net.h"
#include "fs/sock.h"
#include "fs/sock/net_emul_far.h"
#include "kernel/net_ns.h"
#include "misc.h"
#include "platform/platform.h"

#define NET_MAX_IFACES 64
#define NET_LO_INDEX 1

int net_show_nothing(struct net_namespace *UNUSED(ns), struct proc_data *UNUSED(buf)) {
    return 0;
}

int net_show_arp(struct net_namespace *UNUSED(ns), struct proc_data *buf) {
    // The host keeps its neighbours to itself: Darwin gives an app none.
    proc_printf(buf, "IP address       HW type     Flags       HW address            Mask     Device\n");
    return 0;
}

int net_show_flowlabel(struct net_namespace *UNUSED(ns), struct proc_data *buf) {
    proc_printf(buf, "%-5s %-1s %-6s %-6s %-6s %-8s %-32s %s\n",
            "Label", "S", "Owner", "Users", "Linger", "Expires", "Dst", "Opt");
    return 0;
}

int net_show_psched(struct net_namespace *UNUSED(ns), struct proc_data *buf) {
    // The scheduler's clocks: nanoseconds in a microsecond, the shift between
    // them and its ticks, and their rates. tc(8) reads it before anything else.
    proc_printf(buf, "%08x %08x %08x %08x\n", 1000, 64, 1000000, 1000000000);
    return 0;
}

int net_show_softnet_stat(struct net_namespace *UNUSED(ns), struct proc_data *buf) {
    int cpus = get_cpu_count();
    for (int cpu = 0; cpu < cpus; cpu++) {
        for (int i = 0; i < 12; i++)
            proc_printf(buf, "%08x ", 0);
        proc_printf(buf, "%08x\n", cpu);
    }
    return 0;
}

// ---------------------------------------------------------------- addresses

struct net_own_addr {
    uint32_t addr;      // host order
    uint8_t prefix;
    bool broadcast;     // is there one on its network?
};

// The IPv4 addresses of a network's own interfaces.
static int net_own_addrs(struct net_namespace *ns, struct net_own_addr *out, int max) {
    int n = 0;
    if (ns != NULL && atomic_load(&ns->lo_up) && n < max)
        out[n++] = (struct net_own_addr) {INADDR_LOOPBACK, 8, true};
    if (ns != NULL || net_vif_any()) {
        struct net_vif_info vifs[NET_MAX_IFACES];
        int count = net_vif_list(ns, vifs, NET_MAX_IFACES);
        for (int i = 0; i < count && i < NET_MAX_IFACES; i++) {
            for (int j = 0; vifs[i].up && j < vifs[i].n_addrs && n < max; j++) {
                const struct net_vif_addr *a = &vifs[i].addrs[j];
                if (a->v6)
                    continue;
                uint32_t addr;
                memcpy(&addr, a->addr, sizeof(addr));
                out[n++] = (struct net_own_addr) {ntohl(addr), a->prefix, a->prefix < 31};
            }
        }
    }
    if (ns != NULL)
        return n;
    struct ifaddrs *addrs;
    if (host_ifaddrs_get(&addrs) != 0)
        return 0;
    for (const struct ifaddrs *at = addrs; at != NULL && n < max; at = at->ifa_next) {
        if (at->ifa_addr == NULL || at->ifa_addr->sa_family != AF_INET || !(at->ifa_flags & IFF_UP))
            continue;
        uint32_t mask = at->ifa_netmask == NULL ? 0xffffffffu :
            ntohl(((const struct sockaddr_in *) at->ifa_netmask)->sin_addr.s_addr);
        uint8_t prefix = (uint8_t) __builtin_popcount(mask);
        out[n++] = (struct net_own_addr) {
            ntohl(((const struct sockaddr_in *) at->ifa_addr)->sin_addr.s_addr), prefix,
            prefix < 31 && (at->ifa_flags & (IFF_BROADCAST | IFF_LOOPBACK)),
        };
    }
    freeifaddrs(addrs);
    return n;
}

struct net_leaf {
    uint32_t addr;      // host order
    uint8_t prefix;
    const char *what;   // its scope and type
};

struct net_leaves {
    struct net_leaf *leaf;
    size_t count, cap;
};

static void net_leaf_add(struct net_leaves *leaves, uint32_t addr, uint8_t prefix, const char *what) {
    for (size_t i = 0; i < leaves->count; i++)
        if (leaves->leaf[i].addr == addr && leaves->leaf[i].prefix == prefix &&
                strcmp(leaves->leaf[i].what, what) == 0)
            return;
    if (leaves->count == leaves->cap) {
        size_t cap = leaves->cap == 0 ? 32 : leaves->cap * 2;
        struct net_leaf *grown = realloc(leaves->leaf, cap * sizeof(*grown));
        if (grown == NULL)
            return;
        leaves->leaf = grown;
        leaves->cap = cap;
    }
    leaves->leaf[leaves->count++] = (struct net_leaf) {addr, prefix, what};
}

static int net_leaf_compare(const void *a, const void *b) {
    const struct net_leaf *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return (int) x->prefix - (int) y->prefix;
}

// Linux's tree has a node for each place its addresses part. This is one node
// with every leaf in it, which is a tree too, and what scripts read is the
// leaves: "|-- ADDRESS" and then "/32 host LOCAL" is how one finds the
// addresses of a container that has no ip(8).
int net_show_fib_trie(struct net_namespace *ns, struct proc_data *buf) {
    struct net_leaves leaves = {0};
    struct net_own_addr own[NET_MAX_IFACES * 2];
    int n = net_own_addrs(ns, own, NET_MAX_IFACES * 2);
    for (int i = 0; i < n; i++) {
        uint32_t mask = own[i].prefix == 0 ? 0 : 0xffffffffu << (32 - own[i].prefix);
        net_leaf_add(&leaves, own[i].addr, 32, "host LOCAL");
        if (own[i].broadcast)
            net_leaf_add(&leaves, own[i].addr | ~mask, 32, "link BROADCAST");
        if (own[i].addr >> 24 == 127)
            net_leaf_add(&leaves, own[i].addr & mask, own[i].prefix, "host LOCAL");
    }
    int count;
    struct net_vif_route *vroutes = net_vif_routes(ns, &count);
    for (int i = 0; i < count; i++) {
        uint32_t dst;
        memcpy(&dst, vroutes[i].dst, sizeof(dst));
        if (!vroutes[i].v6 && vroutes[i].table == NET_VIF_TABLE_MAIN)
            net_leaf_add(&leaves, ntohl(dst), vroutes[i].prefix,
                    vroutes[i].has_gateway ? "universe UNICAST" : "link UNICAST");
    }
    free(vroutes);
    if (ns == NULL) {
        struct host_route_table routes = {0};
        if (host_route_table_collect(&routes) == 0) {
            for (size_t i = 0; i < routes.count; i++)
                net_leaf_add(&leaves, ntohl(routes.entries[i].destination_be), routes.entries[i].prefix_len,
                        routes.entries[i].gateway_be != 0 ? "universe UNICAST" : "link UNICAST");
            host_route_table_free(&routes);
        }
    }
    if (leaves.count != 0) {
        qsort(leaves.leaf, leaves.count, sizeof(leaves.leaf[0]), net_leaf_compare);
        size_t addresses = 0;
        for (size_t i = 0; i < leaves.count; i++)
            addresses += i == 0 || leaves.leaf[i].addr != leaves.leaf[i - 1].addr;
        // (Both names are for the one table until a rule tells them apart.)
        for (int table = 0; table < 2; table++) {
            proc_printf(buf, "%s:\n  +-- 0.0.0.0/0 %zu 0 0\n", table == 0 ? "Main" : "Local", addresses);
            for (size_t i = 0; i < leaves.count; i++) {
                const struct net_leaf *leaf = &leaves.leaf[i];
                if (i == 0 || leaf->addr != leaves.leaf[i - 1].addr)
                    proc_printf(buf, "     |-- %u.%u.%u.%u\n", leaf->addr >> 24, leaf->addr >> 16 & 0xff,
                            leaf->addr >> 8 & 0xff, leaf->addr & 0xff);
                proc_printf(buf, "        /%u %s\n", leaf->prefix, leaf->what);
            }
        }
    }
    free(leaves.leaf);
    return 0;
}

// ------------------------------------------------------------------- routes

static void net_print_route6(struct proc_data *buf, const uint8_t *dst, unsigned prefix,
        const uint8_t *gateway, uint32_t metric, uint32_t flags, const char *name) {
    static const uint8_t none[16];
    for (int i = 0; i < 16; i++)
        proc_printf(buf, "%02x", dst[i]);
    proc_printf(buf, " %02x %032x 00 ", prefix, 0);
    for (int i = 0; i < 16; i++)
        proc_printf(buf, "%02x", (gateway != NULL ? gateway : none)[i]);
    proc_printf(buf, " %08x %08x %08x %08x %8s\n", metric, 1, 0, flags, name);
}

#define RT6_CONNECTED 0x00000001u       // RTF_UP
#define RT6_GATEWAY 0x00000003u         // RTF_UP | RTF_GATEWAY
#define RT6_ADVERTISED 0x00450003u      // and RTF_ADDRCONF | RTF_DEFAULT | RTF_EXPIRES
#define RT6_LOCAL 0x80200001u           // RTF_LOCAL | RTF_NONEXTHOP | RTF_UP
#define RT6_UNREACHABLE 0x00200200u     // RTF_NONEXTHOP | RTF_REJECT

int net_show_ipv6_route(struct net_namespace *ns, struct proc_data *buf) {
    static const uint8_t any[16], loopback[16] = {[15] = 1};
    {
        int count;
        struct net_vif_route *routes = net_vif_routes(ns, &count);
        struct net_vif_info vif;
        for (int i = 0; i < count; i++) {
            if (routes[i].v6 && net_vif_get(ns, routes[i].oif, NULL, &vif) == 0)
                net_print_route6(buf, routes[i].dst, routes[i].prefix,
                        routes[i].has_gateway ? routes[i].gateway : NULL, routes[i].metric,
                        routes[i].has_gateway ? RT6_GATEWAY : RT6_CONNECTED, vif.name);
        }
        free(routes);
        if (ns != NULL && atomic_load(&ns->lo_addr6))
            net_print_route6(buf, loopback, 128, NULL, 0, RT6_LOCAL, "lo");
        struct net_vif_info vifs[NET_MAX_IFACES];
        count = net_vif_list(ns, vifs, NET_MAX_IFACES);
        for (int i = 0; i < count && i < NET_MAX_IFACES; i++)
            for (int j = 0; vifs[i].up && j < vifs[i].n_addrs; j++)
                if (vifs[i].addrs[j].v6)
                    net_print_route6(buf, vifs[i].addrs[j].addr, 128, NULL, 0, RT6_LOCAL, vifs[i].name);
    }
    if (ns == NULL) {
        struct host_route6 *routes = NULL;
        size_t count = 0;
        if (host_route6_collect(&routes, &count) == 0) {
            for (size_t i = 0; i < count; i++)
                net_print_route6(buf, routes[i].destination, routes[i].prefix_len,
                        routes[i].has_gateway ? routes[i].gateway : NULL,
                        routes[i].local ? 0 : routes[i].has_gateway ? 1024 : 256,
                        routes[i].local ? RT6_LOCAL : routes[i].has_gateway ? RT6_ADVERTISED : RT6_CONNECTED,
                        routes[i].ifname);
            free(routes);
        }
    }
    net_print_route6(buf, any, 0, NULL, 0xffffffffu, RT6_UNREACHABLE, "lo");
    return 0;
}

// ------------------------------------------------------------------- groups

// One multicast group an interface listens to.
struct net_group {
    unsigned ifindex;
    int users;
    uint8_t addr[16];
};

struct net_groups {
    struct net_group *group;
    size_t count, cap;
};

static void net_group_add(struct net_groups *groups, unsigned ifindex, const void *addr, size_t len) {
    if (groups->count == groups->cap) {
        size_t cap = groups->cap == 0 ? 32 : groups->cap * 2;
        struct net_group *grown = realloc(groups->group, cap * sizeof(*grown));
        if (grown == NULL)
            return;
        groups->group = grown;
        groups->cap = cap;
    }
    struct net_group *group = &groups->group[groups->count++];
    *group = (struct net_group) {.ifindex = ifindex, .users = 1};
    memcpy(group->addr, addr, len);
}

// Those that sockets have joined on our own links (fs/sock/mcast.c).
static void net_groups_ours(struct net_groups *groups, struct net_namespace *ns, int family) {
    enum { MOST = 256 };
    struct net_mcast_group *all = malloc(MOST * sizeof(*all));
    for (int v6 = 0; v6 <= 1 && all != NULL; v6++) {
        if (family == (v6 ? AF_INET : AF_INET6))
            continue;
        const int n = net_mcast_list(ns, v6, all, MOST);
        for (int i = 0; i < n; i++) {
            const uint8_t *g = all[i].group;
            const uint8_t hw4[6] = {1, 0, 0x5e, g[1] & 0x7f, g[2], g[3]}, hw6[6] = {0x33, 0x33, g[12], g[13], g[14], g[15]};
            const size_t before = groups->count;
            net_group_add(groups, (unsigned) all[i].ifindex, family != 0 ? g : v6 ? hw6 : hw4, family == 0 ? 6 : v6 ? 16 : 4);
            if (groups->count != before)
                groups->group[before].users = all[i].users;
        }
    }
    free(all);
}

// Those of one family: AF_INET, AF_INET6, or 0 for hardware addresses.
static struct net_groups net_groups(struct net_namespace *ns, const struct net_iface_stats *ifaces, int n_ifaces,
        int family) {
    struct net_groups groups = {0};
#if defined(__APPLE__)
    if (ns == NULL) {
        struct ifmaddrs *list;
        if (getifmaddrs(&list) != 0)
            return groups;
        for (const struct ifmaddrs *at = list; at != NULL; at = at->ifma_next) {
            const struct sockaddr_dl *name = (const struct sockaddr_dl *) at->ifma_name;
            const struct sockaddr *addr = at->ifma_addr;
            if (name == NULL || addr == NULL || addr->sa_family != (family == 0 ? AF_LINK : family))
                continue;
            if (family == AF_INET) {
                net_group_add(&groups, name->sdl_index, &((const struct sockaddr_in *) addr)->sin_addr, 4);
            } else if (family == AF_INET6) {
                struct in6_addr addr6 = ((const struct sockaddr_in6 *) addr)->sin6_addr;
                // The host keeps the interface inside it.
                addr6.s6_addr[2] = addr6.s6_addr[3] = 0;
                net_group_add(&groups, name->sdl_index, &addr6, 16);
            } else if (((const struct sockaddr_dl *) addr)->sdl_alen == 6) {
                net_group_add(&groups, name->sdl_index, LLADDR((const struct sockaddr_dl *) addr), 6);
            }
        }
        freeifmaddrs(list);
        net_groups_ours(&groups, ns, family);
        return groups;
    }
#endif
    net_groups_ours(&groups, ns, family);
    // Everybody listens to the group everybody is in.
    for (int i = 0; i < n_ifaces; i++) {
        static const uint8_t all4[4] = {224, 0, 0, 1}, all6[16] = {0xff, 0x02, [15] = 1};
        static const uint8_t hw4[6] = {1, 0, 0x5e, 0, 0, 1}, hw6[6] = {0x33, 0x33, 0, 0, 0, 1};
        if (!(ifaces[i].flags & IFF_UP) || !(ifaces[i].flags & (IFF_MULTICAST | IFF_LOOPBACK)))
            continue;
        if (family == AF_INET) {
            net_group_add(&groups, ifaces[i].index, all4, 4);
        } else if (family == AF_INET6) {
            net_group_add(&groups, ifaces[i].index, all6, 16);
        } else if (!(ifaces[i].flags & IFF_LOOPBACK)) {
            net_group_add(&groups, ifaces[i].index, hw4, 6);
            net_group_add(&groups, ifaces[i].index, hw6, 6);
        }
    }
    return groups;
}

static int net_ifaces(struct net_namespace *ns, struct net_iface_stats *ifaces) {
    int n = net_iface_snapshot_in(ns, ifaces, NET_MAX_IFACES);
    return n > NET_MAX_IFACES ? NET_MAX_IFACES : n;
}

int net_show_igmp(struct net_namespace *ns, struct proc_data *buf) {
    struct net_iface_stats ifaces[NET_MAX_IFACES];
    int n = net_ifaces(ns, ifaces);
    struct net_groups groups = net_groups(ns, ifaces, n, AF_INET);
    proc_printf(buf, "Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n");
    for (int i = 0; i < n; i++) {
        int here = 0;
        for (size_t j = 0; j < groups.count; j++)
            here += groups.group[j].ifindex == ifaces[i].index;
        if (here == 0)
            continue;
        proc_printf(buf, "%d\t%-10s: %5d %7s\n", (int) ifaces[i].index, ifaces[i].name, here, "V3");
        for (size_t j = 0; j < groups.count; j++) {
            if (groups.group[j].ifindex != ifaces[i].index)
                continue;
            uint32_t group;
            memcpy(&group, groups.group[j].addr, sizeof(group));
            proc_printf(buf, "\t\t\t\t%08X %5d %d:%08lX\t\t%d\n", group, groups.group[j].users, 0, 0ul, 0);
        }
    }
    free(groups.group);
    return 0;
}

int net_show_igmp6(struct net_namespace *ns, struct proc_data *buf) {
    struct net_iface_stats ifaces[NET_MAX_IFACES];
    int n = net_ifaces(ns, ifaces);
    struct net_groups groups = net_groups(ns, ifaces, n, AF_INET6);
    for (int i = 0; i < n; i++) {
        for (size_t j = 0; j < groups.count; j++) {
            if (groups.group[j].ifindex != ifaces[i].index)
                continue;
            proc_printf(buf, "%-4d %-15s ", (int) ifaces[i].index, ifaces[i].name);
            for (int k = 0; k < 16; k++)
                proc_printf(buf, "%02x", groups.group[j].addr[k]);
            // MAF_LOADED, and MAF_NOREPORT for the group nobody reports.
            bool all = groups.group[j].addr[1] == 2 && groups.group[j].addr[15] == 1;
            for (int k = 2; k < 15; k++)
                all = all && groups.group[j].addr[k] == 0;
            proc_printf(buf, " %5d %08X %ld\n", groups.group[j].users, all ? 0xc : 0x4, 0l);
        }
    }
    free(groups.group);
    return 0;
}

int net_show_dev_mcast(struct net_namespace *ns, struct proc_data *buf) {
    struct net_iface_stats ifaces[NET_MAX_IFACES];
    int n = net_ifaces(ns, ifaces);
    struct net_groups groups = net_groups(ns, ifaces, n, 0);
    for (int i = 0; i < n; i++)
        for (size_t j = 0; j < groups.count; j++)
            if (groups.group[j].ifindex == ifaces[i].index)
                proc_printf(buf, "%-4d %-15s %-5d %-5d %02x%02x%02x%02x%02x%02x\n",
                        (int) ifaces[i].index, ifaces[i].name, 1, 0, groups.group[j].addr[0], groups.group[j].addr[1],
                        groups.group[j].addr[2], groups.group[j].addr[3], groups.group[j].addr[4], groups.group[j].addr[5]);
    free(groups.group);
    return 0;
}

// ------------------------------------------------------------------ sockets

int net_show_netlink(struct net_namespace *ns, struct proc_data *buf) {
    struct sock_snapshot sockets = {0};
    int err = sock_snapshot_collect_in(&sockets, ns, AF_NETLINK_, -1);
    if (err >= 0) {
        proc_printf(buf, "%-16s %-3s %-10s %-8s %-8s %-8s %-5s %-8s %-8s %-8s\n",
                "sk", "Eth", "Pid", "Groups", "Rmem", "Wmem", "Dump", "Locks", "Drops", "Inode");
        for (unsigned i = 0; i < sockets.count; i++) {
            struct fd *fd = sockets.fds[i];
            proc_printf(buf, "%016x %-3d %-10u %08x %-8d %-8d %-5d %-8d %-8u %-8lu\n", 0, fd->socket.protocol,
                    fd->socket.netlink_port_id, fd->socket.netlink_groups, 0, 0, 0, 2, 0, sock_inode(fd));
        }
    }
    sock_snapshot_release(&sockets);
    return err < 0 ? err : 0;
}

// How many there are of what, in one family.
struct net_socket_counts {
    unsigned all, tcp, tcp_inuse, tcp_established, udp, udplite, raw;
};

static int net_count_sockets(struct net_namespace *ns, int domain, struct net_socket_counts *counts) {
    struct sock_snapshot sockets = {0};
    *counts = (struct net_socket_counts) {0};
    int err = sock_snapshot_collect_in(&sockets, ns, domain, -1);
    for (unsigned i = 0; err >= 0 && i < sockets.count; i++) {
        struct fd *fd = sockets.fds[i];
        counts->all++;
        if (domain != AF_INET_ && domain != AF_INET6_)
            continue;
        if (fd->socket.type == SOCK_STREAM_) {
            int state = sock_tcp_state(fd);
            counts->tcp++;
            counts->tcp_inuse += state != 7;                            // TCP_CLOSE
            counts->tcp_established += state == 1 || state == 8;        // or TCP_CLOSE_WAIT
        } else if (fd->socket.type == SOCK_RAW_) {
            counts->raw++;
        } else if (fd->socket.type == SOCK_DGRAM_) {
            struct sockaddr_storage local, peer;
            bool has_peer;
            // One with no port yet is in no table to be counted from.
            if (!sock_inet_names(fd, &local, &peer, &has_peer) ||
                    !sock_inet_is_listed(SOCK_DGRAM_, 7, (const struct sockaddr *) &local))
                continue;
            counts->udp += fd->socket.protocol == 0 || fd->socket.protocol == 17;
            counts->udplite += fd->socket.protocol == 136;
        }
    }
    sock_snapshot_release(&sockets);
    return err < 0 ? err : 0;
}

int net_show_sockstat(struct net_namespace *ns, struct proc_data *buf) {
    struct net_socket_counts all, v4, v6;
    int err = net_count_sockets(ns, -1, &all);
    if (err >= 0)
        err = net_count_sockets(ns, AF_INET_, &v4);
    if (err >= 0)
        err = net_count_sockets(ns, AF_INET6_, &v6);
    if (err < 0)
        return err;
    proc_printf(buf, "sockets: used %u\n", all.all);
    proc_printf(buf, "TCP: inuse %u orphan 0 tw 0 alloc %u mem 0\n", v4.tcp_inuse, v4.tcp + v6.tcp);
    proc_printf(buf, "UDP: inuse %u mem 0\n", v4.udp);
    proc_printf(buf, "UDPLITE: inuse %u\n", v4.udplite);
    proc_printf(buf, "RAW: inuse %u\n", v4.raw);
    proc_printf(buf, "FRAG: inuse 0 memory 0\n");
    return 0;
}

int net_show_sockstat6(struct net_namespace *ns, struct proc_data *buf) {
    struct net_socket_counts v6;
    int err = net_count_sockets(ns, AF_INET6_, &v6);
    if (err < 0)
        return err;
    proc_printf(buf, "TCP6: inuse %u\n", v6.tcp_inuse);
    proc_printf(buf, "UDP6: inuse %u\n", v6.udp);
    proc_printf(buf, "UDPLITE6: inuse %u\n", v6.udplite);
    proc_printf(buf, "RAW6: inuse %u\n", v6.raw);
    proc_printf(buf, "FRAG6: inuse 0 memory 0\n");
    return 0;
}

// ----------------------------------------------------------------- counters

// The host's own, which are the whole machine's, as /proc/net/dev's are. Darwin
// keeps each protocol's in one structure that only grows at its end; the iOS SDK
// has no header for most, so these are the places in them of the numbers wanted
// here (netinet/ip_var.h, udp_var.h and icmp_var.h, netinet6/ip6_var.h).
enum {
    IPS_TOTAL = 0, IPS_BADSUM = 1, IPS_TOOSHORT = 2, IPS_TOOSMALL = 3, IPS_BADHLEN = 4, IPS_BADLEN = 5,
    IPS_FRAGMENTS = 6, IPS_FRAGDROPPED = 7, IPS_FRAGTIMEOUT = 8, IPS_FORWARD = 9, IPS_NOPROTO = 13,
    IPS_DELIVERED = 14, IPS_LOCALOUT = 15, IPS_ODROPPED = 16, IPS_REASSEMBLED = 17, IPS_FRAGMENTED = 18,
    IPS_OFRAGMENTS = 19, IPS_CANTFRAG = 20, IPS_NOROUTE = 22, IPS_COUNT,
};
enum {
    UDPS_IPACKETS = 0, UDPS_HDROPS = 1, UDPS_BADSUM = 2, UDPS_BADLEN = 3, UDPS_NOPORT = 4,
    UDPS_FULLSOCK = 6, UDPS_OPACKETS = 9, UDPS_COUNT,
};
#define ICMP_HISTOGRAM 41
enum {
    ICPS_ERROR = 0, ICPS_OUTHIST = 3, ICPS_TOOSHORT = ICPS_OUTHIST + ICMP_HISTOGRAM + 1,
    ICPS_CHECKSUM, ICPS_BADLEN, ICPS_INHIST = ICPS_BADLEN + 2, ICPS_COUNT = ICPS_INHIST + ICMP_HISTOGRAM,
};
enum { IP6S_TOTAL = 0, IP6S_FORWARD = 7, IP6S_DELIVERED = 10, IP6S_LOCALOUT = 11, IP6S_COUNT };

// All zero when the host will not say, and for a network that is not its own.
static void net_host_counters(struct net_namespace *ns, const char *name, void *out, size_t size) {
    memset(out, 0, size);
#if defined(__APPLE__)
    if (ns != NULL)
        return;
    size_t len = 0;
    if (sysctlbyname(name, NULL, &len, NULL, 0) != 0 || len < size)
        return;
    void *all = malloc(len);
    if (all != NULL && sysctlbyname(name, all, &len, NULL, 0) == 0 && len >= size)
        memcpy(out, all, size);
    free(all);
#else
    (void) ns;
    (void) name;
#endif
}

struct net_counter {
    const char *name;
    uint64_t value;
};

// "Tcp: NAMES" and then "Tcp: VALUES".
static void net_print_counters(struct proc_data *buf, const char *group, const struct net_counter *counters,
        size_t count) {
    proc_printf(buf, "%s:", group);
    for (size_t i = 0; i < count; i++)
        proc_printf(buf, " %s", counters[i].name);
    proc_printf(buf, "\n%s:", group);
    for (size_t i = 0; i < count; i++)
        proc_printf(buf, " %lld", (long long) counters[i].value);
    proc_printf(buf, "\n");
}
#define PRINT_COUNTERS(buf, group, counters) net_print_counters(buf, group, counters, array_size(counters))

// What an ICMP message can be, with the number of its type.
static const struct { const char *name; int type; } net_icmp_types[] = {
    {"DestUnreachs", 3}, {"TimeExcds", 11}, {"ParmProbs", 12}, {"SrcQuenchs", 4}, {"Redirects", 5},
    {"Echos", 8}, {"EchoReps", 0}, {"Timestamps", 13}, {"TimestampReps", 14}, {"AddrMasks", 17},
    {"AddrMaskReps", 18},
};
#define ICMP_TYPES array_size(net_icmp_types)

int net_show_snmp(struct net_namespace *ns, struct proc_data *buf) {
    uint32_t ip[IPS_COUNT], udp[UDPS_COUNT], icmp[ICPS_COUNT];
    net_host_counters(ns, "net.inet.ip.stats", ip, sizeof(ip));
    net_host_counters(ns, "net.inet.udp.stats", udp, sizeof(udp));
    net_host_counters(ns, "net.inet.icmp.stats", icmp, sizeof(icmp));
    struct net_socket_counts v4, v6;
    int err = net_count_sockets(ns, AF_INET_, &v4);
    if (err >= 0)
        err = net_count_sockets(ns, AF_INET6_, &v6);
    if (err < 0)
        return err;

    const struct net_counter ip_counters[] = {
        {"Forwarding", 2}, {"DefaultTTL", 64}, {"InReceives", ip[IPS_TOTAL]},
        {"InHdrErrors", (uint64_t) ip[IPS_BADSUM] + ip[IPS_TOOSHORT] + ip[IPS_TOOSMALL] + ip[IPS_BADHLEN] + ip[IPS_BADLEN]},
        {"InAddrErrors", 0}, {"ForwDatagrams", ip[IPS_FORWARD]}, {"InUnknownProtos", ip[IPS_NOPROTO]},
        {"InDiscards", 0}, {"InDelivers", ip[IPS_DELIVERED]}, {"OutRequests", ip[IPS_LOCALOUT]},
        {"OutDiscards", ip[IPS_ODROPPED]}, {"OutNoRoutes", ip[IPS_NOROUTE]},
        {"ReasmTimeout", ip[IPS_FRAGTIMEOUT]}, {"ReasmReqds", ip[IPS_FRAGMENTS]},
        {"ReasmOKs", ip[IPS_REASSEMBLED]}, {"ReasmFails", (uint64_t) ip[IPS_FRAGDROPPED] + ip[IPS_FRAGTIMEOUT]},
        {"FragOKs", ip[IPS_FRAGMENTED]}, {"FragFails", ip[IPS_CANTFRAG]}, {"FragCreates", ip[IPS_OFRAGMENTS]},
    };
    PRINT_COUNTERS(buf, "Ip", ip_counters);

    char names[2][ICMP_TYPES][24];
    struct net_counter icmp_counters[5 + ICMP_TYPES * 2];
    uint64_t in = 0, sent = 0;
    for (int i = 0; i < ICMP_HISTOGRAM; i++) {
        in += icmp[ICPS_INHIST + i];
        sent += icmp[ICPS_OUTHIST + i];
    }
    size_t n = 0;
    icmp_counters[n++] = (struct net_counter) {"InMsgs", in};
    icmp_counters[n++] = (struct net_counter) {"InErrors", (uint64_t) icmp[ICPS_TOOSHORT] + icmp[ICPS_CHECKSUM] + icmp[ICPS_BADLEN]};
    icmp_counters[n++] = (struct net_counter) {"InCsumErrors", icmp[ICPS_CHECKSUM]};
    for (int out = 0; out < 2; out++) {
        if (out) {
            icmp_counters[n++] = (struct net_counter) {"OutMsgs", sent};
            icmp_counters[n++] = (struct net_counter) {"OutErrors", 0};
        }
        for (size_t i = 0; i < ICMP_TYPES; i++) {
            snprintf(names[out][i], sizeof(names[out][i]), "%s%s", out ? "Out" : "In", net_icmp_types[i].name);
            icmp_counters[n++] = (struct net_counter) {names[out][i],
                icmp[(out ? ICPS_OUTHIST : ICPS_INHIST) + net_icmp_types[i].type]};
        }
    }
    net_print_counters(buf, "Icmp", icmp_counters, n);

    // (Darwin keeps its TCP counters from anyone but root.)
    const struct net_counter tcp_counters[] = {
        {"RtoAlgorithm", 1}, {"RtoMin", 200}, {"RtoMax", 120000}, {"MaxConn", (uint64_t) -1},
        {"ActiveOpens", 0}, {"PassiveOpens", 0}, {"AttemptFails", 0}, {"EstabResets", 0},
        {"CurrEstab", v4.tcp_established + v6.tcp_established}, {"InSegs", 0}, {"OutSegs", 0},
        {"RetransSegs", 0}, {"InErrs", 0}, {"OutRsts", 0}, {"InCsumErrors", 0},
    };
    PRINT_COUNTERS(buf, "Tcp", tcp_counters);

    const struct net_counter udp_counters[] = {
        {"InDatagrams", udp[UDPS_IPACKETS]}, {"NoPorts", udp[UDPS_NOPORT]},
        {"InErrors", (uint64_t) udp[UDPS_HDROPS] + udp[UDPS_BADSUM] + udp[UDPS_BADLEN] + udp[UDPS_FULLSOCK]},
        {"OutDatagrams", udp[UDPS_OPACKETS]}, {"RcvbufErrors", udp[UDPS_FULLSOCK]}, {"SndbufErrors", 0},
        {"InCsumErrors", udp[UDPS_BADSUM]}, {"IgnoredMulti", 0}, {"MemErrors", 0},
    };
    PRINT_COUNTERS(buf, "Udp", udp_counters);
    const struct net_counter udplite_counters[] = {
        {"InDatagrams", 0}, {"NoPorts", 0}, {"InErrors", 0}, {"OutDatagrams", 0}, {"RcvbufErrors", 0},
        {"SndbufErrors", 0}, {"InCsumErrors", 0}, {"IgnoredMulti", 0}, {"MemErrors", 0},
    };
    PRINT_COUNTERS(buf, "UdpLite", udplite_counters);
    return 0;
}

// A list of names, each with nothing counted.
static void net_print_uncounted(struct proc_data *buf, const char *group, const char *names) {
    proc_printf(buf, "%s: %s\n%s:", group, names, group);
    for (const char *at = names; at != NULL; at = strchr(at + 1, ' '))
        proc_printf(buf, " 0");
    proc_printf(buf, "\n");
}

int net_show_netstat(struct net_namespace *UNUSED(ns), struct proc_data *buf) {
    net_print_uncounted(buf, "TcpExt",
            "SyncookiesSent SyncookiesRecv SyncookiesFailed EmbryonicRsts PruneCalled RcvPruned OfoPruned "
            "OutOfWindowIcmps LockDroppedIcmps ArpFilter TW TWRecycled TWKilled PAWSActive PAWSEstab DelayedACKs "
            "DelayedACKLocked DelayedACKLost ListenOverflows ListenDrops TCPHPHits TCPPureAcks TCPHPAcks "
            "TCPRenoRecovery TCPSackRecovery TCPSACKReneging TCPSACKReorder TCPRenoReorder TCPTSReorder TCPFullUndo "
            "TCPPartialUndo TCPDSACKUndo TCPLossUndo TCPLostRetransmit TCPRenoFailures TCPSackFailures "
            "TCPLossFailures TCPFastRetrans TCPSlowStartRetrans TCPTimeouts TCPLossProbes TCPLossProbeRecovery "
            "TCPRenoRecoveryFail TCPSackRecoveryFail TCPRcvCollapsed TCPBacklogCoalesce TCPDSACKOldSent "
            "TCPDSACKOfoSent TCPDSACKRecv TCPDSACKOfoRecv TCPAbortOnData TCPAbortOnClose TCPAbortOnMemory "
            "TCPAbortOnTimeout TCPAbortOnLinger TCPAbortFailed TCPMemoryPressures TCPMemoryPressuresChrono "
            "TCPSACKDiscard TCPDSACKIgnoredOld TCPDSACKIgnoredNoUndo TCPSpuriousRTOs TCPMD5NotFound "
            "TCPMD5Unexpected TCPMD5Failure TCPSackShifted TCPSackMerged TCPSackShiftFallback TCPBacklogDrop "
            "PFMemallocDrop TCPMinTTLDrop TCPDeferAcceptDrop IPReversePathFilter TCPTimeWaitOverflow "
            "TCPReqQFullDoCookies TCPReqQFullDrop TCPRetransFail TCPRcvCoalesce TCPOFOQueue TCPOFODrop TCPOFOMerge "
            "TCPChallengeACK TCPSYNChallenge TCPFastOpenActive TCPFastOpenActiveFail TCPFastOpenPassive "
            "TCPFastOpenPassiveFail TCPFastOpenListenOverflow TCPFastOpenCookieReqd TCPFastOpenBlackhole "
            "TCPSpuriousRtxHostQueues BusyPollRxPackets TCPAutoCorking TCPFromZeroWindowAdv TCPToZeroWindowAdv "
            "TCPWantZeroWindowAdv TCPSynRetrans TCPOrigDataSent TCPHystartTrainDetect TCPHystartTrainCwnd "
            "TCPHystartDelayDetect TCPHystartDelayCwnd TCPACKSkippedSynRecv TCPACKSkippedPAWS TCPACKSkippedSeq "
            "TCPACKSkippedFinWait2 TCPACKSkippedTimeWait TCPACKSkippedChallenge TCPWinProbe TCPKeepAlive "
            "TCPMTUPFail TCPMTUPSuccess TCPDelivered TCPDeliveredCE TCPAckCompressed TCPZeroWindowDrop "
            "TCPRcvQDrop TCPWqueueTooBig TCPFastOpenPassiveAltKey TcpTimeoutRehash TcpDuplicateDataRehash "
            "TCPDSACKRecvSegs TCPDSACKIgnoredDubious");
    net_print_uncounted(buf, "IpExt",
            "InNoRoutes InTruncatedPkts InMcastPkts OutMcastPkts InBcastPkts OutBcastPkts InOctets OutOctets "
            "InMcastOctets OutMcastOctets InBcastOctets OutBcastOctets InCsumErrors InNoECTPkts InECT1Pkts "
            "InECT0Pkts InCEPkts ReasmOverlaps");
    return 0;
}

static const char *const net_ip6_names[] = {
    "Ip6InReceives", "Ip6InHdrErrors", "Ip6InTooBigErrors", "Ip6InNoRoutes", "Ip6InAddrErrors",
    "Ip6InUnknownProtos", "Ip6InTruncatedPkts", "Ip6InDiscards", "Ip6InDelivers", "Ip6OutForwDatagrams",
    "Ip6OutRequests", "Ip6OutDiscards", "Ip6OutNoRoutes", "Ip6ReasmTimeout", "Ip6ReasmReqds", "Ip6ReasmOKs",
    "Ip6ReasmFails", "Ip6FragOKs", "Ip6FragFails", "Ip6FragCreates", "Ip6InMcastPkts", "Ip6OutMcastPkts",
    "Ip6InOctets", "Ip6OutOctets", "Ip6InMcastOctets", "Ip6OutMcastOctets", "Ip6InBcastOctets",
    "Ip6OutBcastOctets", "Ip6InNoECTPkts", "Ip6InECT1Pkts", "Ip6InECT0Pkts", "Ip6InCEPkts",
    "Icmp6InMsgs", "Icmp6InErrors", "Icmp6OutMsgs", "Icmp6OutErrors", "Icmp6InCsumErrors",
    "Icmp6InDestUnreachs", "Icmp6InPktTooBigs", "Icmp6InTimeExcds", "Icmp6InParmProblems", "Icmp6InEchos",
    "Icmp6InEchoReplies", "Icmp6InGroupMembQueries", "Icmp6InGroupMembResponses", "Icmp6InGroupMembReductions",
    "Icmp6InRouterSolicits", "Icmp6InRouterAdvertisements", "Icmp6InNeighborSolicits",
    "Icmp6InNeighborAdvertisements", "Icmp6InRedirects", "Icmp6InMLDv2Reports", "Icmp6OutDestUnreachs",
    "Icmp6OutPktTooBigs", "Icmp6OutTimeExcds", "Icmp6OutParmProblems", "Icmp6OutEchos", "Icmp6OutEchoReplies",
    "Icmp6OutGroupMembQueries", "Icmp6OutGroupMembResponses", "Icmp6OutGroupMembReductions",
    "Icmp6OutRouterSolicits", "Icmp6OutRouterAdvertisements", "Icmp6OutNeighborSolicits",
    "Icmp6OutNeighborAdvertisements", "Icmp6OutRedirects", "Icmp6OutMLDv2Reports",
};
static const char *const net_udp6_names[] = {
    "Udp6InDatagrams", "Udp6NoPorts", "Udp6InErrors", "Udp6OutDatagrams", "Udp6RcvbufErrors",
    "Udp6SndbufErrors", "Udp6InCsumErrors", "Udp6IgnoredMulti", "Udp6MemErrors", "UdpLite6InDatagrams",
    "UdpLite6NoPorts", "UdpLite6InErrors", "UdpLite6OutDatagrams", "UdpLite6RcvbufErrors",
    "UdpLite6SndbufErrors", "UdpLite6InCsumErrors", "UdpLite6MemErrors",
};

int net_show_snmp6(struct net_namespace *ns, struct proc_data *buf) {
    uint64_t ip6[IP6S_COUNT];
    net_host_counters(ns, "net.inet6.ip6.stats", ip6, sizeof(ip6));
    const struct net_counter known[] = {
        {"Ip6InReceives", ip6[IP6S_TOTAL]}, {"Ip6InDelivers", ip6[IP6S_DELIVERED]},
        {"Ip6OutForwDatagrams", ip6[IP6S_FORWARD]}, {"Ip6OutRequests", ip6[IP6S_LOCALOUT]},
    };
    for (size_t i = 0; i < array_size(net_ip6_names); i++) {
        uint64_t value = 0;
        for (size_t j = 0; j < array_size(known); j++)
            if (strcmp(known[j].name, net_ip6_names[i]) == 0)
                value = known[j].value;
        proc_printf(buf, "%-32s\t%llu\n", net_ip6_names[i], (unsigned long long) value);
    }
    for (size_t i = 0; i < array_size(net_udp6_names); i++)
        proc_printf(buf, "%-32s\t0\n", net_udp6_names[i]);
    return 0;
}

void net_show_dev_snmp6(int ifindex, struct proc_data *buf) {
    proc_printf(buf, "%-32s\t%d\n", "ifIndex", ifindex);
    for (size_t i = 0; i < array_size(net_ip6_names); i++)
        proc_printf(buf, "%-32s\t0\n", net_ip6_names[i]);
}
