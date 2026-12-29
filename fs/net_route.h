#ifndef FS_NET_ROUTE_H
#define FS_NET_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>

struct ifaddrs;
struct sockaddr;

#define HOST_ROUTE_PROC_FLAG_UP 0x0001
#define HOST_ROUTE_PROC_FLAG_GATEWAY 0x0002
#define HOST_ROUTE_PROC_FLAG_HOST 0x0004

#define HOST_ROUTE_SCOPE_UNIVERSE 0
#define HOST_ROUTE_SCOPE_LINK 253
#define HOST_ROUTE_SCOPE_HOST 254

#define HOST_ROUTE_PROTOCOL_KERNEL 2
#define HOST_ROUTE_PROTOCOL_BOOT 3

// The host's network interfaces by the names a guest knows them by. They are
// the host's own names except for the loopback, which is "lo" on every Linux
// and "lo0" on Darwin: scripts and programs ask for "lo" by name. Everything
// that shows a guest an interface name, or takes one from it, goes through
// these, so no guest sees or can use "lo0". Indexes are the host's.
//
// getifaddrs, for freeifaddrs to free.
int host_ifaddrs_get(struct ifaddrs **list);
// if_nametoindex and if_indextoname (`name` holds IF_NAMESIZE).
unsigned host_ifindex_by_name(const char *name);
char *host_ifname_by_index(unsigned index, char *name);

struct host_route_entry {
    char ifname[IFNAMSIZ];
    uint32_t ifindex;
    uint32_t destination_be;
    uint32_t gateway_be;
    uint32_t mask_be;
    uint32_t prefsrc_be;
    uint32_t proc_flags;
    uint32_t mtu;
    uint8_t prefix_len;
    uint8_t scope;
    uint8_t protocol;
    bool is_default;
};

struct host_route_table {
    struct host_route_entry *entries;
    size_t count;
};

int host_route_table_collect(struct host_route_table *table);
void host_route_table_free(struct host_route_table *table);

// The host's IPv6 routes, as Linux would have them: one to each address of its
// own (`local`), one to each network an address is on, and the default route
// when the host has one. For free() to free.
struct host_route6 {
    char ifname[IFNAMSIZ];
    uint32_t ifindex;
    uint8_t destination[16];
    uint8_t prefix_len;
    bool local;
    bool has_gateway;
    uint8_t gateway[16];
};
int host_route6_collect(struct host_route6 **routes, size_t *count);

// How the host would reach an address (16 bytes, an IPv4 one in the first four):
// the longest prefix it has a route for, and whether the address is one of its
// own. False when it would not. As it was a moment ago, at most.
struct host_reach {
    int prefix;
    uint32_t ifindex;
    bool own;
    bool has_gateway;
    uint8_t gateway[16], src[16];
};
bool host_reaches(bool v6, const uint8_t *dst, struct host_reach *reach);

// The errno a guest is to see when the host refused, on the spot, to connect or
// send to `to`. Darwin says EHOSTUNREACH when it has no route there. Linux says
// ENETUNREACH, and keeps EHOSTUNREACH for a neighbour that does not answer:
// xbps tries its next address after the one and gives up after the other. So
// EHOSTUNREACH stays for an address on one of the host's own networks.
int host_unreachable_errno(const struct sockaddr *to, int host_errno);

#endif
