#ifndef FS_NET_STACK_H
#define FS_NET_STACK_H

// The TCP/IP stack behind a tun or a tap (fs/net_stack.c): it makes packets of
// what the sockets of a private network namespace say, and the other way round.
// docs/dev-net-tun-plan.md says how it all fits.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct fd;
struct net_fwd_path;
struct net_namespace;
struct tun;

// A link of fs/net_vif.c was made, changed or deleted, an address of one, or
// where one is. With no lock of fs/net_vif.c's held.
void net_stack_links_changed(void);

// A packet, or a tap's frame, that a program wrote.
void net_stack_input(struct tun *tun, const void *data, size_t len);
// The hardware address of a neighbour on a tap: told (for good, or until it is asked
// again), read, or forgotten. _ENXIO for one that is not known.
enum net_stack_arp_call { NET_STACK_ARP_SET, NET_STACK_ARP_GET, NET_STACK_ARP_DELETE };
int net_stack_arp(const struct net_namespace *ns, int index, enum net_stack_arp_call call, const uint8_t addr[4], uint8_t mac[6], bool *permanent);
// A tun that had taken no more has room again.
void net_stack_room(struct tun *tun);

// Addresses are 16 bytes, an IPv4 one in the first four; ports are in network
// order. `oif` is the link the route goes through.
struct net_stack_ends {
    struct net_namespace *ns;
    int oif;
    bool v6;
    uint8_t src[16], dst[16];
    uint16_t sport, dport;
    uint8_t ttl;            // or the hop limit; 0 for the usual one
};

// connect() of a TCP socket, whose descriptor is bound and not connected. 0, or
// what connect says. The rest of the calls take a socket that may have nothing
// to do with any of this.
int net_stack_connect(struct fd *sock, const struct net_stack_ends *ends, bool nonblock);
// The same, to wherever fs/net_fwd.c found that it goes: out by the host, to one of
// the machine's own sockets or, from one of those, to one of a private namespace.
int net_stack_connect_path(struct fd *sock, const struct net_fwd_path *path, bool nonblock);
// connect() again: 1 for a socket it says nothing of.
int net_stack_connect_again(struct fd *sock, bool nonblock);
// What poll says of it, or -1 to ask the host.
int net_stack_poll(struct fd *sock);
// Has it a connection through a tun that is not there yet, or any more?
bool net_stack_no_peer(const struct fd *sock);
// And has it none being made either?
bool net_stack_no_connection(const struct fd *sock);
// Is one being made? And before something is sent or received: 0 when not, else
// how it went, or EAGAIN for a call that does not wait.
bool net_stack_connecting(const struct fd *sock);
int net_stack_ready(struct fd *sock, bool nonblock);
// accept() returned `sock`, whose far end has this binding (fs/sock/net_emul.c);
// or, on the machine's own network, this port of the host's loopback.
void net_stack_accepted(struct fd *sock, uint32_t far_id);
void net_stack_accepted_host(struct fd *sock, bool v6, uint16_t port);
// The last descriptor of it is closing, before the host's is.
void net_stack_closing(struct fd *sock);
// connect() to AF_UNSPEC: ends the connection, made or being made, with a reset. false
// when there is none here, or it had finished both ways.
bool net_stack_let_go(struct fd *sock);

// The machine's own network: the port of the host's loopback that datagrams from
// ends->dst for ends->src come from. It is kept until the door is closed.
int net_stack_door(const struct net_stack_ends *ends, uint32_t *door, uint16_t *port);
void net_stack_door_close(uint32_t door);
// A datagram there from one address of ours to another: ECONNREFUSED when nobody
// has the port.
int net_stack_udp_here(const struct net_stack_ends *ends, const void *data, size_t len);

// A datagram out: 0, or an error.
int net_stack_udp_send(const struct net_stack_ends *ends, const void *data, size_t len);
// Is it of a flow that is known, by its ends or as the answer to one? Then its path
// is NET_FWD_KNOWN.
bool net_stack_udp_known(struct net_fwd_path *path);
// An Ethernet frame came in to `ns` by a veth or a bridge, sent by a packet socket or
// for many: a datagram in it goes to whom it is for.
void net_stack_frame_in(struct net_namespace *ns, int index, const uint8_t *frame, size_t len);
int net_stack_udp_path(const struct net_fwd_path *path, const void *data, size_t len);
// An ICMP or ICMPv6 message, whole, with its checksum.
int net_stack_icmp_send(const struct net_stack_ends *ends, const void *data, size_t len);
// An echo request that leaves by the host: its answer comes to path->from.
int net_stack_icmp_path(const struct net_fwd_path *path, const void *data, size_t len);

// What routers say of packets that left by the host is listened for from now on, for as
// long as a socket wants to know (fs/sock/errqueue.c). And look what there is.
void net_stack_listen(bool v6);
void net_stack_hear(void);

// The machine's ports that its rules send into a namespace are listened to here
// (fs/net_fwd.h): the rules have changed, or somebody has begun or ceased to have
// this port, or is about to bind it.
void net_stack_publish_rules(void);
void net_stack_publish_port(uint16_t port);
// (With the number of a guest's socket: that one is about to be closed.)
void net_stack_publish_yield(bool tcp, uint16_t port, uint32_t serial);

// Its last reference is going.
void net_stack_namespace_gone(const struct net_namespace *ns);

#endif
