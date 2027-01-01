#ifndef FS_NET_VIF_H
#define FS_NET_VIF_H

// Virtual network interfaces: veth pairs, dummy links and bridges (fs/net_vif.c).
//
// A network namespace here has had "lo" and nothing else (kernel/net_ns.h).
// These are the interfaces a namespace can be given besides: a veth is two
// ends, each in a namespace, and what one end sends the other receives; a
// dummy is an interface that holds addresses and carries nothing. A bridge
// joins the links that have it as their master: who is behind one of them is
// next to who is behind another, and to the bridge's own addresses. Any of them may
// be in the initial namespace too, beside the host's own interfaces. A tun or
// a tap has a program at its far end (fs/tun.h).
//
// An interface is a name and an index in its namespace, an up flag, an MTU,
// a MAC and addresses; routes are a namespace's own, plus the connected one
// every address on an up interface brings. There is no second network
// behind any of it: what crosses a veth is the namespaces' own traffic, the
// emulated sockets of fs/sock/net_emul.c talking to each other. What a namespace
// forwards is followed a step at a time (net_vif_hop) by fs/net_fwd.c.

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
    NET_VIF_BRIDGE = 5,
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
    int peer_ns_id;     // ...or the number this one has for that (IFLA_LINK_NETNSID)
    int master_index;   // the bridge it is a port of, or 0
    int n_addrs;
    struct net_vif_addr addrs[NET_VIF_MAX_ADDRS];
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
    unsigned qlen;
    bool ether;         // Ethernet, with `mac`; or no hardware address at all
    bool broadcast, multicast, noarp;   // point to point when not broadcast
    const char *kind_name;              // as rtnetlink has it
    struct tun_info tun;                // of a tun or tap
};

// What a route says of the connections that take it: RTA_METRICS, by RTAX_*
// number, 0 for not said. Only the MTU does anything here (IP_MTU); the rest are
// kept for who asks.
#define NET_VIF_RTAX_LOCK 1
#define NET_VIF_RTAX_MTU 2
#define NET_VIF_RTAX_WINDOW 3
#define NET_VIF_RTAX_RTT 4
#define NET_VIF_RTAX_ADVMSS 8
#define NET_VIF_RTAX_HOPLIMIT 10
#define NET_VIF_RTAX_FEATURES 12
#define NET_VIF_RTAX_CC_ALGO 16         // 1 when `congestion` has its name
#define NET_VIF_RTAX_MAX 17
struct net_vif_metrics {
    uint32_t value[NET_VIF_RTAX_MAX + 1];
    char congestion[16];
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
    uint8_t type;       // RTN_UNICAST, or one of the four that go nowhere
    bool connected;     // made by an address, not by a request
    uint32_t table;     // 0 is the main one
    bool host;          // the initial namespace's: through an interface of the host's
    struct net_vif_metrics metrics;
};
#define NET_VIF_SCOPE_LINK 253
#define NET_VIF_SCOPE_NOWHERE 255   // of a deletion: whichever the route has
#define NET_VIF_TABLE_COMPAT 252    // what a table past 255 is called in 8 bits
#define NET_VIF_TABLE_DEFAULT 253
#define NET_VIF_TABLE_MAIN 254
#define NET_VIF_TABLE_LOCAL 255

// What rtnetlink makes of a metric nobody gave: IPv4's is 0.
#define NET_VIF_METRIC6 1024
#define NET_VIF_METRIC6_CONNECTED 256

// The loopback of a private network, which is none of these links.
#define NET_NS_LO_INDEX 1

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
    uint32_t table;
    struct net_vif_metrics metrics;
    // The initial namespace's: it is the host's to carry, and nothing else here
    // is said of it.
    bool host;
};
#define NET_VIF_RTN_UNICAST 1
#define NET_VIF_RTN_BLACKHOLE 6     // EINVAL
#define NET_VIF_RTN_UNREACHABLE 7   // EHOSTUNREACH
#define NET_VIF_RTN_PROHIBIT 8      // EACCES
#define NET_VIF_RTN_THROW 9         // as if this table had none
// What else a rule can go by. `oif` keeps it to one link, 0 for any.
struct net_vif_ask {
    int oif;
    uint32_t mark, uid;
    const uint8_t *src;     // the address it is to leave from, or NULL
};
// _ENETUNREACH for nowhere, or what a route says that goes nowhere.
int net_vif_way(struct net_namespace *ns, bool v6, const uint8_t *dst, const struct net_vif_ask *ask, struct net_vif_way *way);

// Which table is asked, and in what order (`ip rule`). A namespace has Linux's
// three until it is given others.
struct net_vif_rule {
    bool v6, invert;
    uint32_t priority, table;
    uint32_t mark, mask;
    uint8_t action;             // NET_VIF_FR_TO_TABLE, or a NET_VIF_RTN_ that goes nowhere
    uint8_t protocol, tos;
    uint8_t src_len, dst_len, src[16], dst[16];
    char iif[NET_VIF_NAME_MAX], oif[NET_VIF_NAME_MAX];
    int32_t suppress_prefix;    // a route with no longer a prefix is passed over; -1
    bool has_uids;
    uint32_t uid_from, uid_to;
};
#define NET_VIF_FR_TO_TABLE 1
#define NET_VIF_RULES_MAX 256
// Into `out`, up to `max`; returns how many there are.
int net_vif_rules(struct net_namespace *ns, bool v6, struct net_vif_rule *out, int max);
// `any_priority`: none was given. A deletion takes the first that is like it in
// what `said` has of it.
enum net_vif_rule_said {
    NET_VIF_SAID_PRIORITY = 1, NET_VIF_SAID_TABLE = 2, NET_VIF_SAID_MARK = 4, NET_VIF_SAID_MASK = 8,
    NET_VIF_SAID_SUPPRESS = 16, NET_VIF_SAID_UIDS = 32, NET_VIF_SAID_PROTOCOL = 64,
};
int net_vif_rule_add(struct net_namespace *ns, const struct net_vif_rule *rule, bool any_priority, bool exclusive);
int net_vif_rule_delete(struct net_namespace *ns, const struct net_vif_rule *rule, unsigned said);

// The initial namespace's links with their addresses, its routes and its rules, for
// a saved session; and there again, with nobody holding the tuns.
int net_vif_ckpt_save(char **data, size_t *size);
int net_vif_ckpt_restore(const char *data, size_t size);
void net_vif_ckpt_undo(void);

// Are there any at all? (Everything else is skipped while there are none.)
bool net_vif_any(void);

// The interfaces of `ns` (NULL: the initial one), up to `max` into `out`;
// returns how many there are.
int net_vif_list(struct net_namespace *ns, struct net_vif_info *out, int max);
// One, by index (or by name when index is 0): 0, or _ENODEV.
int net_vif_get(struct net_namespace *ns, int index, const char *name, struct net_vif_info *out);
// The first that is up, by its number, or 0.
int net_vif_first(struct net_namespace *ns);
// Does an IPv6 address mean something on one link alone: fe80::/10, or the groups of a
// link or an interface? Which link has to be said with it then.
bool net_is_link_scope(const uint8_t *addr);
// A program holds a tap, or has let go of one: a link may have a carrier now.
void net_vif_carrier_changed(void);
// What /proc/sys/net/ipv4/conf and ipv6/conf have of one link beyond disable_ipv6:
// numbers that are kept and told. _ENODEV for no such link.
enum net_vif_conf {
    NET_VIF_CONF4_ACCEPT_REDIRECTS, NET_VIF_CONF4_ACCEPT_SOURCE_ROUTE, NET_VIF_CONF4_ARP_ANNOUNCE,
    NET_VIF_CONF4_ARP_FILTER, NET_VIF_CONF4_ARP_IGNORE, NET_VIF_CONF4_ARP_NOTIFY, NET_VIF_CONF4_FORWARDING,
    NET_VIF_CONF4_PROXY_ARP, NET_VIF_CONF4_ROUTE_LOCALNET, NET_VIF_CONF4_RP_FILTER, NET_VIF_CONF4_SEND_REDIRECTS,
    NET_VIF_CONF4_SRC_VALID_MARK,
    NET_VIF_CONF6_ACCEPT_DAD, NET_VIF_CONF6_ACCEPT_RA, NET_VIF_CONF6_ACCEPT_REDIRECTS, NET_VIF_CONF6_AUTOCONF,
    NET_VIF_CONF6_FORWARDING, NET_VIF_CONF6_HOP_LIMIT, NET_VIF_CONF6_USE_TEMPADDR,
    NET_VIF_CONFS,
};
int net_vif_conf_get(struct net_namespace *ns, int index, enum net_vif_conf which, int *value);
int net_vif_conf_set(struct net_namespace *ns, int index, enum net_vif_conf which, int value);
// The number of the first link of `ns` after `index`; 0 for none.
int net_vif_after(struct net_namespace *ns, int index);
// The routes of `ns`, in all of its tables, for free() to free; NULL with none.
struct net_vif_route *net_vif_routes(struct net_namespace *ns, int *count);
// Has the initial namespace a link of ours? (What the machine's own sockets do
// is looked at no further while it has none.)
bool net_vif_main(void);
// An interface of the initial namespace by name or number, whether it is a link
// here or one of the host's. 0, and false, for none.
unsigned net_vif_main_index(const char *name);
bool net_vif_main_name(unsigned index, char name[NET_VIF_NAME_MAX]);

// What changed, for whoever listens for it (fs/sock/rtnetlink.c). It is told
// after the change, with none of this file's locks held.
enum net_vif_news {
    NET_VIF_NEWS_LINK, NET_VIF_NEWS_LINK_GONE, NET_VIF_NEWS_ADDR, NET_VIF_NEWS_ADDR_GONE,
    NET_VIF_NEWS_ROUTE, NET_VIF_NEWS_ROUTE_GONE, NET_VIF_NEWS_RULE, NET_VIF_NEWS_RULE_GONE,
};
struct net_vif_event {
    struct net_vif_event *next;
    enum net_vif_news news;
    struct net_namespace *ns;       // only to compare with
    struct net_vif_info vif;        // a link, or that of an address, which is its first here
    struct net_vif_route route;
    struct net_vif_rule rule;
};
void netlink_vif_event(const struct net_vif_event *event);

// RTM_NEWLINK with a kind: a dummy, a bridge, or a veth whose peer is named
// `peer_name` (one is made up when NULL) in `peer_ns`. Its number, or a negative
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
    bool set_master;            // a port of `master` from now on, a bridge's number; 0 for none
    int master;
    bool move;                  // to `to_ns`
    struct net_namespace *to_ns;
};
int net_vif_change(struct net_namespace *ns, int index, const struct net_vif_change *change);

// RTM_NEWADDR / RTM_DELADDR.
// `any_peer`: a deletion that names the address alone, not its subnet.
int net_vif_address(struct net_namespace *ns, int index, bool add, const struct net_vif_addr *addr, bool any_peer);
// Whether a link has no IPv6, by its number (or _ENODEV); and what says so, of
// all there are with 0. Its IPv6 addresses go, and it is given no more (EACCES).
int net_vif_ipv6_disabled(struct net_namespace *ns, int index);
int net_vif_disable_ipv6(struct net_namespace *ns, int index, int disable);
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
// The number `ns` has for another namespace that a veth of its own leads to, or did
// (IFLA_LINK_NETNSID), or -1; and the next one after `number` that it has given, or -1.
int net_vif_ns_number(const struct net_namespace *ns, const struct net_namespace *other);
int net_vif_ns_number_next(const struct net_namespace *ns, int number);

// Is `addr` an address of one of `ns`'s up interfaces?
bool net_vif_local(struct net_namespace *ns, bool v6, const uint8_t *addr);
// The interface of `ns`'s that has `addr`, by its index; 0 for none.
int net_vif_local_index(struct net_namespace *ns, bool v6, const uint8_t *addr);
// Is the IPv4 address the broadcast address of a subnet of one of its links?
bool net_vif_subnet_broadcast(struct net_namespace *ns, const uint8_t *addr);
// The address of `ns`'s that an answer to `to` by this link leaves from. False for none.
bool net_vif_source(struct net_namespace *ns, int index, bool v6, const uint8_t *to, uint8_t src[16]);

// One step of the way of a packet that is in `ns`, for `dst`. The namespaces are
// there to compare with and to ask this of; one of them may be gone by then, and then
// it has no links.
enum net_vif_hop_kind {
    NET_VIF_HOP_HERE,       // it is an address of `ns`'s own
    NET_VIF_HOP_NEXT,       // it goes out by `out`, and comes in to `to` by `in`
    NET_VIF_HOP_HOST,       // out by an interface of the host's (`ns` is the initial one)
    NET_VIF_HOP_TUN,        // out by a tun or a tap
    NET_VIF_HOP_NOBODY,     // out by `out`, where nobody has the address it is sent to
};
struct net_vif_hop {
    enum net_vif_hop_kind kind;
    struct net_vif_way way;
    int out, in;
    char out_name[NET_VIF_NAME_MAX], in_name[NET_VIF_NAME_MAX];
    uint8_t src[16];        // the address of `out`'s that it would have if it were sent from here
    bool has_src;
    struct net_namespace *to;
    bool to_forwards;       // does `to` pass on what is not for it (ip_forward)?
};
int net_vif_hop(struct net_namespace *ns, bool v6, const uint8_t *dst, const struct net_vif_ask *ask, struct net_vif_hop *hop);

// An Ethernet frame that a packet socket (`from`) or the kernel (NULL) puts on a link,
// a veth or a bridge: across it, by the ports that lead to whom it is for, and shown to
// the packet sockets on every link it passes (fs/net_packet.h).
struct fd;
void net_vif_frame(struct net_namespace *ns, int index, const uint8_t *frame, size_t len, const struct fd *from);
// Only shown there: what it carries gets to whom it is for in another way.
void net_vif_frame_shown(struct net_namespace *ns, int index, const uint8_t *frame, size_t len);

#endif
