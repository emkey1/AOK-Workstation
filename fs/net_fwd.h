#ifndef FS_NET_FWD_H
#define FS_NET_FWD_H

// Where a connection, or a datagram, comes to: through the links of fs/net_vif.c
// from one namespace to another, past the packet filter's hooks on the way
// (fs/net_nf.h), and out by the host's own network.
//
// Linux sends a packet along that way and rewrites it as it goes. Here there are no
// packets: the way is walked once, when a connection is made, and what it comes to
// is joined to its beginning (fs/net_stack.c). An answer goes back by the same
// join, and is asked about nowhere: what Linux's connection tracking does with
// `ct state established` is so for every connection. Datagrams have no connection,
// and who has written to whom is remembered for a while (fs/net_fwd.c).

#include "fs/net_stack.h"

struct net_namespace;

enum net_fwd_kind {
    NET_FWD_NS,         // a socket of a private namespace
    NET_FWD_MAIN,       // one of the machine's own, or whoever else listens on the host
    NET_FWD_OUTSIDE,    // beyond the host's interfaces
    NET_FWD_TUN,        // whoever is behind a tun or a tap
    NET_FWD_KNOWN,      // a datagram of a flow there is already
    NET_FWD_MANY,       // everybody on the link `ends.oif`: a broadcast
};

// What the rules ask of the one that sends.
struct net_fwd_who {
    uint32_t mark, uid, gid;
    bool has_owner;
    int oif;            // the link it is kept to, 0 for any
    bool arrives;       // from outside, by the host's interface `oif`
    bool by_host;       // the host carries it, and who hears it asks net_fwd_arrives
};

struct net_fwd_path {
    enum net_fwd_kind kind;
    bool translated;
    struct net_stack_ends from;     // as it was sent
    // And as it arrives: `ns` whose socket or tun it is for, `oif` the tun, or the
    // link it came in by.
    struct net_stack_ends ends;
    // To many: is it to stay in its namespace, and is its own namespace to have none?
    bool stays, no_loop;
    // When it comes to nothing and its sender is to hear so: who says it, and whether
    // it was passed on too often (or else nobody has the port). `ends.ttl` is what was
    // left to it.
    bool told, expired;
    uint8_t teller[16];
};

// path->from says where from, and to where. An address of its own that it has none
// of yet (zeroes) is filled in. 0; _ENETUNREACH; _EHOSTUNREACH when nobody has the
// address; _ECONNREFUSED for a rule that says so; _EPERM for one that drops it as it
// is sent, and _ETIMEDOUT for one that does later on.
int net_fwd_walk(struct net_fwd_path *path, uint8_t protocol, const struct net_fwd_who *who);
// Whether a datagram is for everybody, or a group, on a veth, a bridge or a private
// network's loopback, `who->oif`: 1, with the path
// made; 0 when it is not; _EPERM for a rule that drops it as it is sent.
int net_fwd_many(struct net_fwd_path *path, const struct net_fwd_who *who);
// What the rules of its namespace say of one that has come, by the link `came->oif`, to
// an address there: 0, _ECONNREFUSED or _ETIMEDOUT, as above. `hears` is 0, or the socket
// that a datagram is for whose own address is not known (net_fwd_said).
int net_fwd_arrives(const struct net_stack_ends *came, uint8_t protocol, uint32_t hears);
// The socket `hears` has sent a datagram there, and what comes from there answers it.
void net_fwd_said(uint32_t hears, bool v6, const uint8_t *to, uint16_t port);
// The calling task's own, for a socket with this mark.
struct net_fwd_who net_fwd_own(uint32_t mark, int oif);

// The namespace's links are gone, and so will it be: once nobody is on a way that
// led through it.
void net_fwd_namespace_gone(void);

// Rules were changed.
void net_fwd_changed(struct net_namespace *ns);

#endif
