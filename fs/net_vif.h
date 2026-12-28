#ifndef FS_NET_VIF_H
#define FS_NET_VIF_H

// Virtual network interfaces: veth pairs and dummy links (fs/net_vif.c).
//
// A network namespace here has had "lo" and nothing else (kernel/net_ns.h).
// These are the interfaces a namespace can be given besides: a veth is two
// ends, each in a namespace, and what one end sends the other receives; a
// dummy is an interface that holds addresses and carries nothing. Either may
// be in the initial namespace too, beside the host's own interfaces. A tun or
// a tap has a program at its far end (fs/tun.h).
//
// An interface is a name and an index in its namespace, an up flag, an MTU,
// a MAC and addresses; routes are a namespace's own, plus the connected one
// every address on an up interface brings. There is no second network
// behind any of it: what crosses a veth is the namespaces' own traffic, the
// emulated sockets of fs/sock/net_emul.c talking to each other. Nothing is forwarded
// further than the far end of one veth.

#include <stdbool.h>
#include <stdint.h>
#include "fs/tun.h"

struct net_namespace;

#define NET_VIF_MAX_ADDRS 16
#define NET_VIF_NAME_MAX 16

enum net_vif_kind {
    NET_VIF_VETH = 1,
    NET_VIF_DUMMY = 2,
    NET_VIF_TUN = 3,    // IP packets: no address of its own, and point to point
    NET_VIF_TAP = 4,
};

struct net_vif_addr {
    bool v6;
    uint8_t prefix;
    uint8_t addr[16];   // network order; IPv4 in the first four bytes
    // The far end of a point-to-point link, or `addr` again. The subnet that is
    // reached straight through the link is this one's.
    uint8_t dst[16];
    uint8_t broadcast[4];   // IPv4's, or 0.0.0.0
    bool no_prefix_route;   // IFA_F_NOPREFIXROUTE: it was to make no route
    bool route_deleted;     // the route it made, until the link comes up again
};

// Is addrs[i] a further address in the subnet of one before it (IFA_F_SECONDARY)?
// Only the first makes a route.
bool net_vif_addr_secondary(const struct net_vif_addr *addrs, int i);

// One interface as a listing shows it: copied out, so nothing is held.
struct net_vif_info {
    int index;
    char name[NET_VIF_NAME_MAX];
    enum net_vif_kind kind;
    bool up;
    bool lower_up;      // up, and (a veth) its peer up too: the carrier
    unsigned mtu;
    uint8_t mac[6];
    int peer_index;     // a veth's other end, in its own namespace's numbers
    bool peer_here;     // ...which is this namespace
    int n_addrs;
    struct net_vif_addr addrs[NET_VIF_MAX_ADDRS];
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
    unsigned qlen;
    bool ether;         // Ethernet, with `mac`; or no hardware address at all
    bool broadcast, multicast, noarp;   // point to point when not broadcast
    const char *kind_name;              // as rtnetlink has it
    struct tun_info tun;                // of a tun or tap
};

struct net_vif_route {
    bool v6;
    uint8_t prefix;
    uint8_t dst[16];
    bool has_gateway;
    uint8_t gateway[16];
    bool has_src;
    uint8_t src[16];    // the address to leave from, when a route says
    int oif;            // 0: whichever interface reaches the gateway
    bool onlink;        // the gateway is on the link whatever the addresses say
    uint32_t metric;
    uint8_t protocol, scope;    // RTPROT_*, RT_SCOPE_* as rtnetlink has them
    uint8_t type;       // RTN_UNICAST, or one of the three that go nowhere
    bool connected;     // made by an address, not by a request
};

// What rtnetlink makes of a metric nobody gave: IPv4's is 0.
#define NET_VIF_METRIC6 1024
#define NET_VIF_METRIC6_CONNECTED 256

// Which way a packet for `dst` goes.
struct net_vif_way {
    bool local, broadcast;  // to an address of the namespace's own; to a whole subnet
    int oif;                // the link, 0 for the loopback
    bool has_gateway;
    uint8_t gateway[16];
    uint8_t src[16];        // the address it leaves from, if the link has any
    bool has_src;
    uint32_t metric;
    uint8_t protocol;
};
#define NET_VIF_RTN_UNICAST 1
#define NET_VIF_RTN_BLACKHOLE 6     // EINVAL
#define NET_VIF_RTN_UNREACHABLE 7   // EHOSTUNREACH
#define NET_VIF_RTN_PROHIBIT 8      // EACCES
// _ENETUNREACH for nowhere, or what a route says that goes nowhere. `oif` keeps it to one link, 0 for any.
int net_vif_way(struct net_namespace *ns, bool v6, const uint8_t *dst, int oif, struct net_vif_way *way);

// Are there any at all? (Everything else is skipped while there are none.)
bool net_vif_any(void);

// The interfaces of `ns` (NULL: the initial one), up to `max` into `out`;
// returns how many there are.
int net_vif_list(struct net_namespace *ns, struct net_vif_info *out, int max);
// One, by index (or by name when index is 0): 0, or _ENODEV.
int net_vif_get(struct net_namespace *ns, int index, const char *name, struct net_vif_info *out);
// The routes of `ns`: connected ones first.
int net_vif_routes(struct net_namespace *ns, struct net_vif_route *out, int max);

// RTM_NEWLINK with a kind: a dummy, or a veth whose peer is named
// `peer_name` (one is made up when NULL) in `peer_ns`. 0 or a negative
// errno: EEXIST for a name taken, EINVAL for a bad one.
int net_vif_create(struct net_namespace *ns, enum net_vif_kind kind, const char *name,
        const char *peer_name, struct net_namespace *peer_ns);
// RTM_DELLINK: a veth goes with its peer.
int net_vif_delete(struct net_namespace *ns, int index);

struct net_vif_change {
    const char *name;           // NULL: as it is
    int up;                     // -1: as it is
    unsigned mtu;               // 0: as it is
    const uint8_t *mac;         // NULL: as it is
    bool move;                  // to `to_ns`
    struct net_namespace *to_ns;
};
int net_vif_change(struct net_namespace *ns, int index, const struct net_vif_change *change);

// RTM_NEWADDR / RTM_DELADDR.
// `any_peer`: a deletion that names the address alone, not its subnet.
int net_vif_address(struct net_namespace *ns, int index, bool add, const struct net_vif_addr *addr, bool any_peer);
// The old way (SIOCSIFADDR and the others): one part of the link's first IPv4
// address. A new address makes the rest anew, and 0.0.0.0 takes it away; for the
// others EADDRNOTAVAIL if there is none.
enum net_vif_addr4_part {
    NET_VIF_ADDR4_LOCAL,
    NET_VIF_ADDR4_PEER,
    NET_VIF_ADDR4_BROADCAST,
    NET_VIF_ADDR4_MASK,     // ones, then zeroes
};
int net_vif_set_address4(struct net_namespace *ns, int index, enum net_vif_addr4_part part, const uint8_t value[4]);
// RTM_NEWROUTE / RTM_DELROUTE. An addition beside a route to the same place with
// the same metric is EEXIST, unless it takes its place or (IPv4) goes behind it.
// NET_VIF_ROUTE_CHANGE is a replacement with nothing to replace ENOENT. A deletion
// takes the first that has all that `route` says of itself.
enum net_vif_route_how {NET_VIF_ROUTE_DELETE, NET_VIF_ROUTE_ADD, NET_VIF_ROUTE_REPLACE,
                        NET_VIF_ROUTE_CHANGE, NET_VIF_ROUTE_PREPEND, NET_VIF_ROUTE_APPEND};
int net_vif_route_change(struct net_namespace *ns, enum net_vif_route_how how, const struct net_vif_route *route);

// A tun or tap whose other half is `tun` (fs/tun.c): the link takes the reference
// it is given. `name` may be empty, or have a %d for the first number free.
int net_vif_tun_create(struct net_namespace *ns, enum net_vif_kind kind, const char *name, struct tun *tun);
// A link by its name: 0 with *tun its other half with a reference, or NULL for
// a link of another kind; _ENODEV for none.
int net_vif_tun_find(struct net_namespace *ns, const char *name, enum net_vif_kind *kind, struct tun **tun);
// The link of `tun`, wherever it is now and whatever its name, or _ENODEV.
int net_vif_tun_info(struct tun *tun, struct net_vif_info *out);
void net_vif_tun_delete(struct tun *tun);
// For fs/net_stack.c: how many there are, wherever they are; the n-th, with a
// reference; and where one is (_ENODEV when its link is gone).
int net_vif_tun_count(void);
bool net_vif_tun_nth(int n, struct tun **tun, struct net_namespace **ns, struct net_vif_info *out);
int net_vif_tun_where(const struct tun *tun, struct net_namespace **ns, struct net_vif_info *out);

// The last reference to `ns` is going: its interfaces, and a veth's peer
// wherever it is, go with it.
void net_vif_namespace_gone(struct net_namespace *ns);

// Is `addr` an address of one of `ns`'s up interfaces?
bool net_vif_local(struct net_namespace *ns, bool v6, const uint8_t *addr);
// The interface of `ns`'s that has `addr`, by its index; 0 for none.
int net_vif_local_index(struct net_namespace *ns, bool v6, const uint8_t *addr);

// Where a packet from `ns` to `dst` goes: 0, with *to the namespace whose
// address it is (`ns` itself for one of its own) and `src` (16 bytes) the
// address it leaves from; or _ENETUNREACH with no route, _EHOSTUNREACH when
// the route leads nowhere that has the address (a dummy, a veth whose far
// end is down or is not it). Through a tun or a tap it is 0 with *to NULL, and
// *oif the link: whoever is there, it is fs/net_stack.c's to reach.
int net_vif_resolve(struct net_namespace *ns, bool v6, const uint8_t *dst,
        struct net_namespace **to, uint8_t *src, int *oif);

#endif
