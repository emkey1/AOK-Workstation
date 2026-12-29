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
struct net_namespace;
struct tun;

// A link of fs/net_vif.c was made, changed or deleted, an address of one, or
// where one is. With no lock of fs/net_vif.c's held.
void net_stack_links_changed(void);

// A packet, or a tap's frame, that a program wrote.
void net_stack_input(struct tun *tun, const void *data, size_t len);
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

// The machine's own network: the port of the host's loopback that datagrams from
// ends->dst for ends->src come from. It is kept until the door is closed.
int net_stack_door(const struct net_stack_ends *ends, uint32_t *door, uint16_t *port);
void net_stack_door_close(uint32_t door);
// A datagram there from one address of ours to another: ECONNREFUSED when nobody
// has the port.
int net_stack_udp_here(const struct net_stack_ends *ends, const void *data, size_t len);

// A datagram out: 0, or an error.
int net_stack_udp_send(const struct net_stack_ends *ends, const void *data, size_t len);
// An ICMP or ICMPv6 message, whole, with its checksum.
int net_stack_icmp_send(const struct net_stack_ends *ends, const void *data, size_t len);

#endif
