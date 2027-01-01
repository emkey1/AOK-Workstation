#ifndef FS_SOCK_NET_EMUL_FAR_H
#define FS_SOCK_NET_EMUL_FAR_H

// What fs/net_stack.c asks of the sockets of a private network namespace
// (fs/sock/net_emul.c). Addresses are 16 bytes, ports in network order. An
// address handed back is the host's, of the binding found.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "misc.h"

struct fd;
struct net_namespace;
struct net_stack_ends;

// The TCP socket that listens at `dst`, and the UDP one that is bound there, for what
// comes in by the link `iif` (0: by the loopback).
bool net_emul_listener(const struct net_namespace *ns, bool v6, const uint8_t *dst, uint16_t port, int iif,
        struct sockaddr_un *un, uint_t *len);
bool net_emul_dgram_binding(const struct net_namespace *ns, bool v6, const uint8_t *dst, uint16_t port, int iif,
        struct sockaddr_un *un, uint_t *len);

// Multicast on our own links (fs/sock/mcast.c). Is the address a group? Is anybody in
// `ns` in this one, on that link? And does `sock` take one from `from` there?
struct net_mcast_group {
    bool v6;
    int ifindex, users;
    uint8_t group[16];
};
bool net_is_group(bool v6, const uint8_t *addr);
bool net_mcast_heard(const struct net_namespace *ns, bool v6, int ifindex, const uint8_t *group);
bool sock_mcast_takes(struct fd *sock, bool v6, int ifindex, const uint8_t *group, const uint8_t *from);
int net_mcast_list(const struct net_namespace *ns, bool v6, struct net_mcast_group *out, int most);

// Every UDP socket that hears what is sent to many at `dst`. How many; free() them if any.
struct net_hearer {
    struct sockaddr_storage at;
    uint_t len;
};
int net_emul_dgram_hearers(const struct net_namespace *ns, bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, int iif,
        struct net_hearer **hearers);
bool net_emul_for_many(const struct net_namespace *ns, bool v6, const uint8_t *addr);

// A binding for a far end that is no socket here: whoever is sent something from
// a host socket bound to it reads `addr` and `port` as its peer's, and `to` as
// its own, and that it came by the link `iif` with that time to live (0: not known). Nothing finds it as a destination.
int net_emul_far_bind(bool v6, const uint8_t *addr, uint16_t port, const uint8_t *to, int iif, uint8_t ttl,
        uint32_t *id, struct sockaddr_un *un, uint_t *len);
void net_emul_far_release(uint32_t id);

// What an app may not connect to on the host (the lockdown port): 0, or _EPERM.
int sock_net_host_gate(const void *addr);
void inet_write_addr(int domain, void *addr, uint_t *addr_len, bool v6, const uint8_t *bytes, uint16_t port);
bool net_emul_addr_bytes(const void *addr, uint8_t out[16]);
void net_emul_icmp_set_checksum(uint8_t *msg, size_t len, bool v6, const uint8_t *src, const uint8_t *dst);

// A host address nobody has.
int net_emul_fresh_addr(struct sockaddr_un *un, uint_t *len);

// An ICMP error, as its sender's socket is told of it.
struct net_said {
    int error;              // the host's number of it
    bool final;             // or a socket that did not ask may yet hear from there
    uint8_t type, code, ttl;
    uint32_t info;
    uint8_t teller[16];
    const void *data;       // what was sent, after UDP's header or from ICMP's on
    size_t len;
};
// That nobody has the port; or that it was passed on too often.
void net_said_refused(struct net_said *said, bool v6, const uint8_t *teller, const void *data, size_t len);
void net_said_expired(struct net_said *said, bool v6, const uint8_t *teller, const void *data, size_t len);

// To a socket, of what it sent there; `connected`: to that (fs/sock/errqueue.c). And to
// those that send by the host, whose ICMP messages the stack listens for while any of them
// wants to know.
void sock_told(struct fd *sock, bool v6, const uint8_t *dst, uint16_t port, const struct net_said *said, bool connected);
bool sock_errq_host_wants(void);
void sock_errq_heard(bool v6, uint8_t protocol, uint16_t sport, const uint8_t *dst, uint16_t dport, const struct net_said *said);

// A datagram from src to dst came to nothing: to the socket that sent it.
void net_emul_dgram_error(const struct net_namespace *ns, bool v6, const uint8_t *src, uint16_t sport,
        const uint8_t *dst, uint16_t dport, const struct net_said *said);

// As that, of a UDP or ICMP packet of `from` that had `ttl` left, and to whoever listens in
// its namespace, who hears the ICMP message itself.
void net_emul_undelivered(const struct net_stack_ends *from, uint8_t protocol, uint8_t ttl, const struct net_said *said);

// An ICMP message came in: every raw socket of its kind hears it.
void net_emul_icmp_arrived(const struct net_namespace *ns, bool v6, const uint8_t *msg, size_t len,
        const uint8_t *from, const uint8_t *to, uint8_t ttl);
// A router or the far end said no to an echo request with this id (network order), sent
// to `dst`: to the ping socket that has it, and to the raw ones that asked.
void net_emul_icmp_error(const struct net_namespace *ns, bool v6, uint16_t id, const uint8_t *dst, const struct net_said *said);

// SO_SNDTIMEO, which is how long a connect waits. False for ever.
bool sock_connect_timeout(const struct fd *sock, struct timespec *timeout);

#endif
