#ifndef FS_NET_NF_H
#define FS_NET_NF_H

// nf_tables: the packet filter's rules, and what they say of a connection.
//
// A network namespace has the tables that nft, iptables-nft and netavark give it
// over NETLINK_NETFILTER (fs/sock/nf_tables.c). They are asked where Linux asks
// them, at the hooks a packet passes on its way (fs/net_fwd.c), but once for each
// connection, by its first packet: nothing here is made of packets, and what
// follows one goes where it went. So a rule sees a connection that is new, and the
// one that lets through what is established has nothing to do.
//
// The machine's own connections go by the host, and are asked about only where they
// have to do with a link of ours, or are sent elsewhere (dnat).

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct fd;
struct net_namespace;

enum net_nf_hook {
    NET_NF_PREROUTING, NET_NF_INPUT, NET_NF_FORWARD, NET_NF_OUTPUT, NET_NF_POSTROUTING, NET_NF_HOOKS,
};

// The kinds of address `fib` and addrtype know (RTN_*).
#define NET_NF_ADDR_UNICAST 1
#define NET_NF_ADDR_LOCAL 2
#define NET_NF_ADDR_BROADCAST 3
#define NET_NF_ADDR_MULTICAST 5

// A connection, as its first packet has it. Addresses are 16 bytes, an IPv4 one in
// the first four; ports are in network order.
struct net_nf_flow {
    bool v6;
    uint8_t proto;                      // IPPROTO_*
    uint8_t src[16], dst[16];
    uint16_t sport, dport;              // of ICMP: the echo's id, and nothing
    uint8_t icmp_type;
    uint32_t mark, ct_mark;
    uint32_t uid, gid;
    bool has_owner;
    size_t len;
    bool look;                          // it will be asked about again: not counted yet
    // As it was sent, before anything was made of it.
    uint8_t first_src[16], first_dst[16];
    uint16_t first_sport, first_dport;
    // Where it is, which the caller says before each hook. `masquerade` is the
    // address it has if it is to leave by one of the link it goes out of.
    int in, out;
    const char *in_name, *out_name;     // or NULL
    uint8_t src_type, dst_type;         // NET_NF_ADDR_*
    uint8_t masquerade[16];
    // What was made of it, and how much work the rules have been on all its way.
    bool dnat, snat;
    uint32_t work;
};

enum net_nf_verdict {NET_NF_ACCEPT, NET_NF_DROP, NET_NF_REJECT};
// Its addresses and ports are changed by a rule that says so.
enum net_nf_verdict net_nf_ask(struct net_namespace *ns, enum net_nf_hook hook, struct net_nf_flow *flow);
// Has the namespace any chain there? (Any at all, with NET_NF_HOOKS.)
bool net_nf_any(struct net_namespace *ns, enum net_nf_hook hook);
// The ports a rule compares a destination port with, in host order: where a
// connection to nobody may be meant for somebody. Up to `max` of them.
int net_nf_ports(struct net_namespace *ns, uint16_t *ports, int max);

void net_nf_namespace_gone(struct net_namespace *ns);
// The initial namespace's, for a saved session.
int net_nf_ckpt_save(struct net_namespace *const *nss, unsigned n, char **data, size_t *size);
int net_nf_ckpt_restore(const char *data, size_t size);

// A datagram to a NETLINK_NETFILTER socket, whole.
int netlink_handle_netfilter(struct fd *sock, const void *req, size_t len);

#endif
