#ifndef FS_SOCK_NET_MAIN_H
#define FS_SOCK_NET_MAIN_H

// The machine's own sockets and a tun or tap of the initial network namespace
// (fs/sock/net_main.c). An address is 16 bytes, an IPv4 one in the first four;
// ports are in network order.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include "misc.h"

struct net_said;
struct fd;

// ---- for the calls on a socket. Each takes any socket, and while there is no
// tun there does no more than look whether there is.

// It can be reached from now on: a TCP socket that listens, or a UDP one with a
// port. And no longer: before its host socket is closed.
void net_main_open(struct fd *sock);
// For a saved session: the address of one that is bound to a tun's, as the host
// writes it. False for any other.
// The address of one of our links it was bound to, whatever it is connected to since.
bool net_main_bound_addr(struct fd *sock, void *addr);
bool net_main_ckpt_addr(struct fd *sock, void *addr, uint32_t *len);
void net_main_close(struct fd *sock);
// bind() to a host-format address: 1 when it is not one of our links'.
int net_main_bind(struct fd *sock, const void *addr);
// connect(): 0 when it is one of the host's, 2 when it goes on as one, `addr`
// being by then where to; or 1, and *result is what the call says.
int net_main_connect(struct fd *sock, void *addr, uint_t *addr_len, bool nonblock, int *result);
// A UDP or ping socket was connected on the host, or lets go of its peer.
void net_main_connected(struct fd *sock);
void net_main_disconnected(struct fd *sock);
// What the host says is its name, or its peer's, made what it is here.
void net_main_local_name(const struct fd *sock, void *addr);
void net_main_peer_name(const struct fd *sock, void *addr);
// A datagram out: its length, or an error, or 1 << 30 for one that is the host's.
#define NET_MAIN_HOSTS (1 << 30)
int net_main_send(struct fd *sock, const struct msghdr *msg);
// The same for an ICMP message, which is whole; `dest` NULL to a connected one's.
int net_main_send_icmp(struct fd *sock, const struct iovec *iov, size_t count, const void *dest);
// A datagram came in from the host address `addr`: whom it is from; and in the
// host's control messages where it was sent to.
void net_main_from(const struct fd *sock, void *addr);
void net_main_control(const struct fd *sock, const void *from, struct msghdr *msg);
// An ICMP message came in: its sender is put into the msg_name, if there is one,
// and into the IP header a raw socket has before it; and its time to live.
void net_main_icmp_from(struct fd *sock, struct msghdr *msg, size_t len, bool peek);
// A socket of its own that sends beside a connected one: the address to bind.
void net_main_beside(const struct fd *sock, struct sockaddr_storage *own);

// Is this the number of an interface, the host's or one of ours?
bool net_main_has_index(unsigned index);

// ---- for fs/net_stack.c

// Is this echo request the one the host was given to make the reply of a tun's
// from? With no message: has the socket sent a ping by a tun?
bool net_main_icmp_is_own(struct fd *sock, const uint8_t *msg);

// Whether, and where on the host, somebody listens at `dst`, or has the UDP port
// there for datagrams from `from` (that came in by the link `iif`, or 0).
bool net_main_listener(bool v6, const uint8_t *dst, uint16_t port, struct sockaddr_storage *to, uint_t *len);
struct net_hearer;
int net_main_dgram_hearers(bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, uint16_t from_port, int iif,
        struct net_hearer **hearers);
bool net_main_dgram_binding(bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, uint16_t from_port, int iif,
        struct sockaddr_storage *to, uint_t *len);
// What comes from this port of the host's loopback is from `far`, and for `local`,
// by the link `index`. The second ends that, but for what is under way still.
struct net_main_ends {
    bool tcp, v6;
    uint8_t far[16], local[16];
    uint16_t far_port, local_port;
    int index;
    uint8_t ttl;        // a datagram's, 0 when it is not known
};
bool net_main_name(uint16_t host_port, const struct net_main_ends *ends);
// accept() has a connection from the host address `addr`: whether it is one of
// those, and then `addr` is made whom it is from. And its socket, once there is one.
bool net_main_accepting(const struct fd *listener, void *addr, uint_t *addr_len,
        struct net_main_ends *ends, uint16_t *host_port);
// Do the rules turn away the connection `host` that `listener` has accepted from there?
bool net_main_refuses(struct fd *listener, int host, const void *from);
// Whether a UDP socket's datagrams from the host are asked about; and whether there is one
// to be received, as sock_ping_heard has it: those the rules drop are taken out.
bool net_main_asks(const struct fd *sock);
int net_main_heard(struct fd *sock);
// It sends this by the host: what answers it is let in.
void net_main_said(struct fd *sock, const struct msghdr *msg);
void net_main_accepted(struct fd *sock, const struct net_main_ends *ends, uint16_t host_port);
void net_main_unname(bool tcp, bool v6, uint16_t host_port, int fd);
void net_main_dgram_error(bool v6, const uint8_t *src, uint16_t sport, const uint8_t *dst, uint16_t dport, const struct net_said *said);
void net_main_icmp_arrived(bool v6, const uint8_t *msg, size_t len, const uint8_t *from, const uint8_t *to, uint8_t ttl);
void net_main_icmp_error(bool v6, uint16_t id, const uint8_t *dst, const struct net_said *said);
uint16_t net_main_port(const void *addr);
void net_main_no_delay(int fd);
bool net_main_is_loopback(const void *addr);
// The next that can be reached after the one with this number, 0 for the first; and
// another descriptor of its host socket, or -1.
struct net_main_open_port {
    uint32_t serial;
    bool tcp, v6, any;
    uint8_t addr[16];
    uint16_t port;
};
bool net_main_next_open(uint32_t after, struct net_main_open_port *open);
int net_main_dup_open(uint32_t serial);
// The host's loopback, as an address of one family.
void net_main_loopback(bool v6, uint16_t port, struct sockaddr_storage *addr, uint_t *len);
// ...and as `sock` has to be given it: an IPv6 socket has its own way to say an
// IPv4 one.
void net_main_loopback_for(const struct fd *sock, bool v6, uint16_t port, struct sockaddr_storage *addr, uint_t *len);

#endif
