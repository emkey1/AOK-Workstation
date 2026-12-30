#ifndef FS_NET_PACKET_H
#define FS_NET_PACKET_H

// Packet sockets (fs/sock/packet.c), for what carries packets: each one that passes a
// link is shown to those that listen there.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct fd;
struct net_namespace;
struct net_vif_info;

// Is there any? Asked before anything is made ready to be shown.
bool net_packet_any(void);

// `frame` leaves by the link `vif` of `ns`, or came in by it: with its Ethernet header
// on a link that has one, else an IP packet. `from` is the packet socket that sent it,
// which does not hear it, or NULL.
void net_packet_seen(const struct net_namespace *ns, const struct net_vif_info *vif, const void *frame, size_t len,
        bool leaving, const struct fd *from);

// An IP packet as a frame, with room for its headers: what a datagram that goes from
// one socket to another here would have been. free() it. `ether` is the header to give
// it (two addresses), or NULL for none.
uint8_t *net_packet_make(bool v6, uint8_t protocol, const uint8_t *src, const uint8_t *dst, uint8_t ttl,
        const uint8_t ether[12], const void *payload, size_t len, size_t *made);
// One that `ns` sends goes by without one: it is shown on the links it passes.
void net_packet_passes(struct net_namespace *ns, bool v6, uint8_t protocol, const uint8_t *src, const uint8_t *dst,
        int oif, uint8_t ttl, const void *payload, size_t len);
// As that, for a UDP datagram without its header; `refused` when nobody has the port.
struct net_stack_ends;
void net_packet_datagram(const struct net_stack_ends *ends, const void *data, size_t len, bool refused);

#endif
