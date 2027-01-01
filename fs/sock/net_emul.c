#include "fs/sock/sock_internal.h"
#include "fs/net_packet.h"
#include "fs/sock/net_emul_far.h"
#include "fs/net_fwd.h"
#include "fs/net_nf.h"
#include "fs/net_stack.h"

// ---- Network namespaces (kernel/net_ns.h) ----------------------------------

struct net_namespace *net_ns_retain(struct net_namespace *ns) {
    if (ns != NULL)
        atomic_fetch_add(&ns->refcount, 1);
    return ns;
}

void net_ns_release(struct net_namespace *ns) {
    if (ns != NULL && atomic_fetch_sub(&ns->refcount, 1) == 1) {
        // Its interfaces go with it, and a veth's far end too (fs/net_vif.h).
        net_vif_namespace_gone(ns);
        net_stack_namespace_gone(ns);
        net_fwd_namespace_gone();
        net_nf_namespace_gone(ns);
        user_ns_release(ns->user_ns);
        free(atomic_load(&ns->sysctls));
        free(ns);
    }
}

struct net_namespace *net_ns_new(struct user_namespace *owner) {
    struct net_namespace *ns = calloc(1, sizeof(*ns));
    if (ns == NULL)
        return NULL;
    atomic_init(&ns->refcount, 1);
    ns->inode = ns_alloc_inum();
    ns->user_ns = user_ns_retain(owner);
    atomic_init(&ns->ping_group[0], 1);
    return ns;
}

struct net_namespace *current_net_ns(void) {
    return current != NULL ? current->net_ns : NULL;
}

bool current_net_is_host(void) {
    return current_net_ns() == NULL;
}

// Is this an inet socket of a private network namespace: one that must never
// reach the host's network?
bool sock_net_private_inet(const struct fd *sock) {
    return sock->socket.net_ns != NULL &&
        (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_);
}

// A host-format address: loopback (127/8, ::1, or 127/8 mapped into IPv6)?
static bool host_sockaddr_is_loopback(const void *addr) {
    const struct sockaddr *sa = addr;
    if (sa->sa_family == AF_INET)
        return (ntohl(((const struct sockaddr_in *) sa)->sin_addr.s_addr) >> 24) == 127;
    if (sa->sa_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *) sa)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(a6))
            return true;
        return IN6_IS_ADDR_V4MAPPED(a6) && a6->s6_addr[12] == 127;
    }
    return false;
}

// Port 62078 is lockdown: the service through which an iPhone or iPad does
// installing and signing apps, debugging and pairing. Through a loopback VPN a
// program on the device can reach its own lockdown, and that is how a shell in
// an iSH-based app became an on-device sideloading tool. The App Store build
// refuses the port, to guest and native programs alike (native libc's connect
// arrives here too), at any address; builds for sideloading leave it open.
// See sock_refuse_lockdown in sock.h. EPERM, as Linux reports a connection its
// own firewall refuses, with a line in dmesg saying why.
#define LOCKDOWN_PORT 62078
bool sock_refuse_lockdown = false;

int sock_net_host_gate(const void *addr) {
    if (!sock_refuse_lockdown)
        return 0;
    const struct sockaddr *sa = addr;
    in_port_t port;
    if (sa->sa_family == AF_INET)
        port = ((const struct sockaddr_in *) addr)->sin_port;
    else if (sa->sa_family == AF_INET6)
        port = ((const struct sockaddr_in6 *) addr)->sin6_port;
    else
        return 0;
    if (ntohs(port) != LOCKDOWN_PORT)
        return 0;
    static _Atomic unsigned reported = 0;
    if (atomic_fetch_add(&reported, 1) < 4)
        printk("AOK-Workstation: refused a connection to port %d (lockdown, an iPhone "
               "or iPad's device services): this build does not allow it\n", LOCKDOWN_PORT);
    return _EPERM;
}

// What a destination gets from a socket of a private network namespace, where
// nothing is carried anywhere: ECONNREFUSED on loopback -- nothing can be
// listening, since listen() is refused there -- and ENETUNREACH beyond it.
// 0 for a socket this does not concern, and for AF_UNSPEC (a disconnect).
// Every destination a program names (connect, sendto, sendmsg, sendmmsg) comes
// through here first, so the lockdown refusal above is made here too.
int sock_net_dest_gate(const struct fd *sock, const void *addr) {
    int lockdown = sock_net_host_gate(addr);
    if (lockdown < 0)
        return lockdown;
    // (A TCP or UDP socket there is translated instead: net_emul_dest.)
    if (!sock_net_private_inet(sock) || sock->socket.net_emul)
        return 0;
    const struct sockaddr *sa = addr;
    if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
        return 0;
    // (Loopback too, until "lo" is up: there is no route to it.)
    return host_sockaddr_is_loopback(addr) && atomic_load(&sock->socket.net_ns->lo_up)
        ? _ECONNREFUSED : _ENETUNREACH;
}

// bind() for an inet socket of a private network namespace: recorded, and
// reported back by getsockname, with nothing bound on the host -- a host bind
// would be a door onto the machine's network (a UDP socket bound there
// receives whatever the LAN sends it). To the wildcard address, or to a
// loopback address the namespace's "lo" has been given.
static _Atomic unsigned net_ns_next_port = 0;

// A host-format inet address as its family and bytes: IPv4 in the first
// four, and an IPv4-mapped IPv6 address as the IPv4 one it is. true for IPv6.
bool net_emul_addr_bytes(const void *addr, uint8_t out[16]) {
    const struct sockaddr *sa = addr;
    memset(out, 0, 16);
    if (sa->sa_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *) addr)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            memcpy(out, &a6->s6_addr[12], 4);
            return false;
        }
        memcpy(out, a6->s6_addr, 16);
        return true;
    }
    memcpy(out, &((const struct sockaddr_in *) addr)->sin_addr, 4);
    return false;
}

// An address of no one's: everybody's, a group's, or a subnet's broadcast address.
bool net_emul_for_many(const struct net_namespace *ns, bool v6, const uint8_t *addr) {
    static const uint8_t all[4] = {255, 255, 255, 255}, none[4];
    if (v6)
        return addr[0] == 0xff;
    return memcmp(addr, all, 4) == 0 || memcmp(addr, none, 4) == 0 || (addr[0] & 0xf0) == 224 ||
        net_vif_subnet_broadcast((struct net_namespace *) ns, addr);
}

static bool net_emul_bytes_loopback(bool v6, const uint8_t *bytes) {
    static const uint8_t lo6[16] = {[15] = 1};
    return v6 ? memcmp(bytes, lo6, 16) == 0 : bytes[0] == 127;
}

// The other way: family and bytes (and a port, network order) as a host
// address in `sock`'s own family -- an IPv4 one IPv4-mapped for an IPv6
// socket.
void net_emul_write_addr(const struct fd *sock, void *addr, uint_t *addr_len,
        bool v6, const uint8_t *bytes, uint16_t port) {
    inet_write_addr(sock->socket.domain, addr, addr_len, v6, bytes, port);
    if (v6 && net_is_link_scope(bytes) && sock->socket.so_bindtodevice[0] != '\0')
        inet_write_scope(addr, net_emul_device(sock));
}

// One that means something on one link alone is told with it.
void inet_write_scope(void *addr, int index) {
    struct sockaddr_in6 *in6 = addr;
    if (in6->sin6_family == AF_INET6 && index > 0 && net_is_link_scope(in6->sin6_addr.s6_addr))
        in6->sin6_scope_id = (uint32_t) index;
}

// And a socket that is bound or connected to one is kept to that link, as on Linux.
int sock_link_scope(struct fd *sock, const void *addr, bool connecting) {
    const struct sockaddr_in6 *in6 = addr;
    if (in6->sin6_family != AF_INET6 || !net_is_link_scope(in6->sin6_addr.s6_addr))
        return 0;
    const int scope = (int) in6->sin6_scope_id, bound = net_emul_device(sock);
    if (scope == 0 || bound != 0)
        return bound != 0 && (scope == 0 || scope == bound) ? 0 : _EINVAL;
    return net_emul_bind_device(sock, scope) < 0 ? connecting ? _ENETUNREACH : _ENODEV : 0;
}

void inet_write_addr(int domain, void *addr, uint_t *addr_len, bool v6, const uint8_t *bytes, uint16_t port) {
    memset(addr, 0, sizeof(struct sockaddr_in6));
    if (domain == AF_INET6_) {
        struct sockaddr_in6 *in6 = addr;
#ifdef __APPLE__
        in6->sin6_len = sizeof(*in6);
#endif
        in6->sin6_family = AF_INET6;
        in6->sin6_port = port;
        if (v6) {
            memcpy(in6->sin6_addr.s6_addr, bytes, 16);
        } else {
            in6->sin6_addr.s6_addr[10] = in6->sin6_addr.s6_addr[11] = 0xff;
            memcpy(&in6->sin6_addr.s6_addr[12], bytes, 4);
        }
        *addr_len = sizeof(*in6);
    } else {
        struct sockaddr_in *in = addr;
#ifdef __APPLE__
        in->sin_len = sizeof(*in);
#endif
        in->sin_family = AF_INET;
        in->sin_port = port;
        if (!v6)
            memcpy(&in->sin_addr, bytes, 4);
        *addr_len = sizeof(*in);
    }
}
int sock_net_private_bind(struct fd *sock, void *addr, size_t addr_len) {
    struct net_namespace *ns = sock->socket.net_ns;
    struct sockaddr *sa = addr;
    if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
        return _EAFNOSUPPORT;
    if (sock->socket.bind_deferred || sock->socket.net_emul_bound)
        return _EINVAL;     // bound already
    bool wildcard = sa->sa_family == AF_INET
        ? ((struct sockaddr_in *) sa)->sin_addr.s_addr == htonl(INADDR_ANY)
        : IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *) sa)->sin6_addr);
    if (!wildcard) {
        uint8_t bytes[16];
        bool v6 = net_emul_addr_bytes(addr, bytes);
        if (host_sockaddr_is_loopback(addr)) {
            bool assigned = !v6 ? atomic_load(&ns->lo_addr4) : atomic_load(&ns->lo_addr6);
            if (!assigned)
                return _EADDRNOTAVAIL;
        } else if (!net_vif_local(ns, v6, bytes) && !net_emul_for_many(ns, v6, bytes)) {
            // (An address of one of its links, fs/net_vif.h, or one that is for many.)
            return _EADDRNOTAVAIL;
        }
        int err = sock_link_scope(sock, addr, false);
        if (err < 0)
            return err;
        if (v6 && net_is_link_scope(bytes) && bytes[0] != 0xff && net_vif_local_index(ns, v6, bytes) != net_emul_device(sock))
            return _EADDRNOTAVAIL;
    }
    in_port_t *port = sa->sa_family == AF_INET ? &((struct sockaddr_in *) sa)->sin_port
                                               : &((struct sockaddr_in6 *) sa)->sin6_port;
    if (sock->socket.net_emul_icmp) {
        // A raw socket's bind names an address and no port, and a ping
        // socket's an id for one: recorded.
        const uint16_t id = *port;
        memcpy(sock->socket.deferred_addr, addr,
               addr_len < sizeof(sock->socket.deferred_addr) ? addr_len : sizeof(sock->socket.deferred_addr));
        sock->socket.deferred_addr_len = (socklen_t) addr_len;
        sock->socket.bind_deferred = true;
        net_emul_icmp_named(sock, id);
        return 0;
    }
    if (*port != 0 && ntohs(*port) < sysctl_unprivileged_port_start(ns) && !ns_capable(ns->user_ns, CAP_NET_BIND_SERVICE_))
        return _EACCES;
    if (sock->socket.net_emul) {
        // Recorded first, so that the binding fills the port into it.
        memcpy(sock->socket.deferred_addr, addr,
               addr_len < sizeof(sock->socket.deferred_addr) ? addr_len : sizeof(sock->socket.deferred_addr));
        sock->socket.deferred_addr_len = (socklen_t) addr_len;
        sock->socket.bind_deferred = true;
        int err = net_emul_bind_port(sock, *port, wildcard);
        if (err < 0)
            sock->socket.bind_deferred = false;
        return err;
    }
    // A port of the socket's own when it asked for any.
    if (*port == 0)
        *port = htons((uint16_t) (32768 + atomic_fetch_add(&net_ns_next_port, 1) % 28000));
    memcpy(sock->socket.deferred_addr, addr,
           addr_len < sizeof(sock->socket.deferred_addr) ? addr_len : sizeof(sock->socket.deferred_addr));
    sock->socket.deferred_addr_len = (socklen_t) addr_len;
    sock->socket.bind_deferred = true;
    return 0;
}

// ---- Loopback in a private network namespace --------------------------------
//
// The namespace's own traffic: a TCP or UDP socket there talking to another
// one there, over 127.0.0.1 or ::1. None of it may touch the host's network,
// so none of it is the host's TCP or UDP: such a socket's host socket is an
// AF_UNIX one of the matching kind (stream for TCP, datagram for UDP), and a
// port is a binding in the table below, each with a host path of its own.
//
//   bind(127.0.0.1:P)     the table gains (namespace, kind, P), and the host
//                         socket is bound to that entry's path
//   connect / sendto      the destination port is looked up in the caller's
//                         namespace and the host call goes to its path;
//                         nobody bound there is ECONNREFUSED for TCP and a
//                         datagram dropped for UDP, as on Linux
//   accept / recvfrom     the host hands back the other end's path, which is
//                         a binding too (a socket that connects or sends is
//                         bound first, to a port of its own, as Linux binds
//                         it), and that is read back as 127.0.0.1:port
//
// IPv4 and IPv6 each have their ports, as on Linux: a server binds
// 0.0.0.0:P and [::]:P both (nginx and sshd do, with IPV6_V6ONLY on the
// second), and a listener on [::1]:P is not reached at 127.0.0.1:P. The one
// place they meet is Linux's too: an IPv6 socket bound to the wildcard
// WITHOUT IPV6_V6ONLY is "dual", takes IPv4's port with it, and is what an
// IPv4 destination finds when no IPv4 socket has the port. Within a family
// one port is one binding, whatever address it named. The socket stays
// AF_INET or AF_INET6 to everything the guest can ask of it.

struct net_emul_bind {
    const struct net_namespace *ns; // compared, never followed; NULL for a far
                                    // end that is no socket (net_emul_far_bind)
    bool named;                     // by bind(), and not for want of a port
    bool gone;                      // closed, and kept for whoever has yet to read what
                                    // it sent, and asks who that was
    struct fd *sock;                // whose it is, for as long as it is here
    bool listening;
    bool dgram;
    bool v6;                        // an IPv6 address, or an AF_INET6 socket's wildcard
    bool dual;                      // ...that takes IPv4's traffic too
    bool wildcard;                  // bound to any address, or else to `addr`
    uint8_t addr[16];               // (an IPv4 one in the first four bytes)
    uint16_t port;                  // network order
    uint32_t id;                    // unix_socket_next_id(): names the host path
    int device;                     // SO_BINDTODEVICE's link: it hears that one alone
    int iif;                        // ...and the link its traffic last came in by, or 0
    // Where its traffic last went, and from which address: what the far end
    // reads back as this socket's address (a sender's, a connecting client's)
    // and as its own (an accepted connection's). Loopback until it is sent
    // across a veth (fs/net_vif.h).
    bool route_set, route_v6;
    uint8_t src[16], dst[16], ttl;
    struct list links;
};
static lock_t net_emul_lock = LOCK_INITIALIZER;
static struct list net_emul_binds;

// Does a binding's address take traffic for `dst` (NULL: for any)? The
// wildcard does; so does one loopback address for another, as it always has
// here; any other address only for itself.
static bool net_emul_bind_takes(const struct net_emul_bind *bind, bool v6, const uint8_t *dst) {
    if (bind->wildcard || dst == NULL)
        return true;
    bool bind_v6 = bind->v6 && !bind->dual;
    if (bind_v6 != v6)
        return false;
    if (net_emul_bytes_loopback(v6, bind->addr) && net_emul_bytes_loopback(v6, dst))
        return true;
    return memcmp(bind->addr, dst, v6 ? 16 : 4) == 0;
}

static struct net_emul_bind *net_emul_by_id_locked(uint32_t id) {
    struct net_emul_bind *entry;
    if (list_null(&net_emul_binds))
        list_init(&net_emul_binds);
    list_for_each_entry(&net_emul_binds, entry, links)
        if (entry->id == id)
            return entry;
    return NULL;
}

static int net_emul_bind_score(const struct net_emul_bind *bind) {
    return (bind->wildcard ? 0 : 2) + (bind->device != 0);
}

// The binding a destination of the given family (and address, or NULL)
// finds when it comes in by the link `iif` (0: the loopback; negative: whatever the
// link), or with `any` the first one of either family (is the port free for anyone?).
static struct net_emul_bind *net_emul_find_locked(const struct net_namespace *ns, bool dgram,
        uint16_t port, bool v6, bool any, const uint8_t *dst, int iif) {
    if (list_null(&net_emul_binds))
        list_init(&net_emul_binds);
    if (iif == 0)
        iif = NET_NS_LO_INDEX;
    struct net_emul_bind *bind, *dual = NULL, *found = NULL;
    list_for_each_entry(&net_emul_binds, bind, links) {
        if (bind->gone || bind->ns != ns || bind->dgram != dgram || bind->port != port)
            continue;
        if (any)
            return bind;
        if (iif > 0 && bind->device != 0 && bind->device != iif)
            continue;
        // (Of those that share a port, one bound to the address before one that is
        // not, then one bound to the link; and the last that came.)
        struct net_emul_bind **as = bind->v6 == v6 && net_emul_bind_takes(bind, v6, dst) ? &found : !v6 && bind->dual ? &dual : NULL;
        if (as != NULL && (*as == NULL || net_emul_bind_score(bind) > net_emul_bind_score(*as)))
            *as = bind;
    }
    return found != NULL ? found : dual;
}

// Would a new binding of the port collide with one that is there? Its own
// family's always, unless the two name different addresses and neither is
// the wildcard; the other family's when either of the two is dual.
// Datagram sockets may share one when all of them ask to (SO_REUSEADDR, or SO_REUSEPORT).
static bool net_emul_conflict_locked(const struct fd *sock, bool dgram, uint16_t port,
        bool v6, bool dual, bool wildcard, const uint8_t *addr, int device) {
    const struct net_namespace *ns = sock->socket.net_ns;
    if (list_null(&net_emul_binds))
        list_init(&net_emul_binds);
    struct net_emul_bind *bind;
    list_for_each_entry(&net_emul_binds, bind, links) {
        if (bind->gone || bind->ns != ns || bind->dgram != dgram || bind->port != port)
            continue;
        if (bind->device != 0 && device != 0 && bind->device != device)
            continue;       // each hears a link of its own
        if (dgram && bind->sock != NULL && ((sock->socket.reuseaddr && bind->sock->socket.reuseaddr) ||
                    (sock->socket.reuseport && bind->sock->socket.reuseport)))
            continue;
        if (bind->dual || dual)
            return true;
        if (bind->v6 == v6 && net_emul_bind_takes(bind, v6, wildcard ? NULL : addr))
            return true;
    }
    return false;
}

bool sock_net_emul_dgram(const struct fd *sock) {
    // (Everything but a stream: a raw ICMP socket is connectionless too,
    // though nothing of its is ever looked up in the table.)
    return (sock->socket.type & SOCKET_TYPE_MASK) != SOCK_STREAM_;
}

// The host address of binding `id`.
static int net_emul_host_addr(uint32_t id, struct sockaddr_un *un, uint_t *len) {
    memset(un, 0, sizeof(*un));
    size_t path_len = 0;
    int err = unix_host_sun_path(id, un, &path_len);
    if (err < 0)
        return err;
    un->sun_family = AF_UNIX;
#ifdef __APPLE__
    un->sun_len = (unsigned char) (offsetof(struct sockaddr_un, sun_path) + path_len);
#endif
    *len = (uint_t) (offsetof(struct sockaddr_un, sun_path) + path_len);
    return 0;
}

// Bind `sock` to `port` (network order; 0 for a free one of the kernel's
// choosing), on the wildcard address or a loopback one. EADDRINUSE for a
// port something in the namespace has.
static _Atomic unsigned net_emul_next_port = 0;

// The link it is bound to (SO_BINDTODEVICE), 0 for none.
int net_emul_device(const struct fd *sock) {
    const char *name = sock->socket.so_bindtodevice;
    struct net_vif_info info;
    if (name[0] == '\0' || strcmp(name, "lo") == 0)
        return name[0] == '\0' ? 0 : NET_NS_LO_INDEX;
    return net_vif_get(sock->socket.net_ns, 0, name, &info) == 0 ? info.index : -1;
}

int net_emul_bind_device(struct fd *sock, int index) {
    char name[sizeof(sock->socket.so_bindtodevice)] = "";
    struct net_vif_info info;
    if (index == NET_NS_LO_INDEX)
        strcpy(name, "lo");
    else if (index != 0 && net_vif_get(sock->socket.net_ns, index, NULL, &info) < 0)
        return _ENODEV;
    else if (index != 0)
        snprintf(name, sizeof(name), "%s", info.name);
    memcpy(sock->socket.so_bindtodevice, name, sizeof(name));
    if (!sock->socket.net_emul_bound)
        return 0;
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_by_id_locked(sock->socket.net_emul_id);
    if (entry != NULL)
        entry->device = index;
    unlock(&net_emul_lock);
    return 0;
}

int net_emul_bind_port(struct fd *sock, uint16_t port, bool wildcard) {
    if (sock->socket.net_emul_bound)
        return _EINVAL;
    bool dgram = sock_net_emul_dgram(sock);
    bool v6 = sock->socket.domain == AF_INET6_;
    bool dual = v6 && wildcard && !sock->socket.net_emul_v6only;
    // The address bind() named, recorded before this was called; none for a
    // socket bound because it connected or sent.
    uint8_t addr[16] = {0};
    bool addr_v6 = v6;
    if (!wildcard && sock->socket.bind_deferred)
        addr_v6 = net_emul_addr_bytes(sock->socket.deferred_addr, addr);
    else
        wildcard = true;
    struct net_emul_bind *entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
        return _ENOMEM;
    const int device = net_emul_device(sock);
    lock(&net_emul_lock, 0);
    if (port == 0) {
        for (int tries = 0; tries < 28000 && port == 0; tries++) {
            uint16_t candidate = htons((uint16_t) (32768 + atomic_fetch_add(&net_emul_next_port, 1) % 28000));
            // (A port nobody has in either family: what Linux hands out.)
            if (net_emul_find_locked(sock->socket.net_ns, dgram, candidate, false, true, NULL, -1) == NULL)
                port = candidate;
        }
    } else if (net_emul_conflict_locked(sock, dgram, port, addr_v6, dual, wildcard, addr, device)) {
        port = 0;
    }
    if (port == 0) {
        unlock(&net_emul_lock);
        free(entry);
        return _EADDRINUSE;
    }
    // The family is the address's: an AF_INET6 socket on an IPv4-mapped
    // address takes IPv4's traffic and none of IPv6's, and holds the port
    // against an IPv4 bind of that address. Recorded as the socket's, it
    // collided with nothing, itself included.
    *entry = (struct net_emul_bind) {.ns = sock->socket.net_ns, .sock = sock, .dgram = dgram, .v6 = addr_v6, .dual = dual,
                                     .wildcard = wildcard, .port = port, .id = unix_socket_next_id(), .device = device,
                                     .named = sock->socket.bind_deferred};
    memcpy(entry->addr, addr, sizeof(addr));
    list_add(&net_emul_binds, &entry->links);
    unlock(&net_emul_lock);

    struct sockaddr_un un;
    uint_t len;
    int err = net_emul_host_addr(entry->id, &un, &len);
    if (err >= 0) {
        unlink(un.sun_path);
        if (bind(sock->real_fd, (struct sockaddr *) &un, len) < 0)
            err = errno_map();
    }
    if (err < 0) {
        lock(&net_emul_lock, 0);
        list_remove(&entry->links);
        unlock(&net_emul_lock);
        free(entry);
        return err;
    }
    sock->socket.net_emul_bound = true;
    sock->socket.net_emul_id = entry->id;
    // What getsockname reports: the address bind() was given, or the
    // wildcard for a socket bound because it sent (a connect then names the
    // address it leaves from: net_emul_dest).
    if (!sock->socket.bind_deferred) {
        uint8_t none[16] = {0};
        uint_t len = 0;
        net_emul_write_addr(sock, sock->socket.deferred_addr, &len, sock->socket.domain == AF_INET6_, none, 0);
        sock->socket.deferred_addr_len = (socklen_t) len;
        sock->socket.bind_deferred = true;
    }
    // (sin_port and sin6_port are at the same place.)
    ((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port = port;
    return 0;
}

// The socket is closing: its port is free again.
void net_emul_release(struct fd *sock) {
    if (!sock->socket.net_emul_bound)
        return;
    enum { GONE_KEPT = 256 };
    static int gone;
    struct net_emul_bind *entry, *found = NULL, *oldest = NULL;
    lock(&net_emul_lock, 0);
    if (!list_null(&net_emul_binds)) {
        list_for_each_entry(&net_emul_binds, entry, links) {
            if (entry->id == sock->socket.net_emul_id) {
                found = entry;
                break;
            }
        }
    }
    const uint32_t id = found != NULL ? found->id : 0;
    if (found != NULL)
        list_remove(&found->links);
    if (found != NULL && found->route_set) {
        list_add_tail(&net_emul_binds, &found->links);
        found->gone = true;
        found->sock = NULL;
        found->listening = false;
        found = NULL;
        if (++gone > GONE_KEPT) {
            list_for_each_entry(&net_emul_binds, entry, links)
                if (entry->gone && oldest == NULL)
                    oldest = entry;
            list_remove(&oldest->links);
            gone--;
        }
    }
    unlock(&net_emul_lock);
    if (id != 0) {
        struct sockaddr_un un;
        uint_t len;
        if (net_emul_host_addr(id, &un, &len) >= 0)
            unlink(un.sun_path);
    }
    free(found);
    free(oldest);
    sock->socket.net_emul_bound = false;
}

int net_emul_renewed(struct fd *sock) {
    net_emul_disconnected(sock);
    if (!sock->socket.net_emul_bound)
        return 0;
    bool named = false, wildcard = false;
    uint16_t port = 0;
    lock(&net_emul_lock, 0);
    const struct net_emul_bind *entry = net_emul_by_id_locked(sock->socket.net_emul_id);
    if (entry != NULL) {
        named = entry->named;
        wildcard = entry->wildcard;
        port = entry->port;
    }
    unlock(&net_emul_lock);
    net_emul_release(sock);
    if (named)
        return net_emul_bind_port(sock, port, wildcard);
    sock->socket.bind_deferred = false;
    sock->socket.deferred_addr_len = 0;
    return 0;
}

// The link that what it sends to `dst` has to leave by, or 0. (The loopback's own
// addresses are reached whatever link it is bound to.)
static int net_emul_way_device(const struct fd *sock, bool v6, const uint8_t *dst) {
    return net_emul_bytes_loopback(v6, dst) ? 0 : net_emul_device(sock);
}

// How a datagram for many leaves: by the link it names itself (`oif`: its packet
// information's, or its address's scope), the one its socket is kept to, the one that
// is the socket's for groups, or the one that is the way there.
static int net_emul_way_many(struct fd *sock, int oif, bool v6, const uint8_t *dst, struct net_vif_way *way) {
    struct net_namespace *ns = sock->socket.net_ns;
    const bool group = net_is_group(v6, dst);
    struct net_vif_ask ask = {.oif = net_emul_device(sock), .mark = sock->socket.so_mark, .uid = current != NULL ? current->euid : 0};
    if (ask.oif == 0)
        ask.oif = oif != 0 ? oif : group ? sock_mcast_link(sock, v6) : 0;
    if (ask.oif == NET_NS_LO_INDEX) {
        *way = (struct net_vif_way) {.oif = NET_NS_LO_INDEX, .has_src = true};
        if (v6)
            way->src[15] = 1;
        else
            way->src[0] = 127, way->src[3] = 1;
        return atomic_load(&ns->lo_up) ? 0 : _ENETUNREACH;
    }
    int err = net_vif_way(ns, v6, dst, &ask, way);
    // (Every link of Linux's has a route to IPv6's groups.)
    if (err == _ENETUNREACH && v6 && group && ask.oif == 0 && (ask.oif = net_vif_first(ns)) != 0)
        err = net_vif_way(ns, v6, dst, &ask, way);
    return err;
}

int net_emul_scope(const void *dest) {
    const struct sockaddr_in6 *in6 = dest;
    return in6->sin6_family == AF_INET6 && net_is_link_scope(in6->sin6_addr.s6_addr) ? (int) in6->sin6_scope_id : 0;
}

// How traffic from `sock` to `dest` (host format) leaves: `src` is the address it
// has then, and `dst` the one it is for. ENETUNREACH with no route. Where it comes to
// is for net_fwd_walk to say.
int net_emul_route(struct fd *sock, const void *dest, int oif, bool *v6, uint8_t src[16], uint8_t dst[16]) {
    if (oif == 0)
        oif = net_emul_scope(dest);
    struct net_namespace *ns = sock->socket.net_ns;
    *v6 = net_emul_addr_bytes(dest, dst);
    // A socket bound to an address sends from that one.
    uint8_t bound[16];
    static const uint8_t zero[16];
    // (One bound to a broadcast address or a group hears there, and does not send from it.)
    const bool own = sock->socket.bind_deferred && net_emul_addr_bytes(sock->socket.deferred_addr, bound) == *v6 &&
        memcmp(bound, zero, 16) != 0 && !net_emul_for_many(ns, *v6, bound);
    if (net_emul_bytes_loopback(*v6, dst)) {
        if (!atomic_load(&ns->lo_up))
            return _ENETUNREACH;
        if (own) {
            memcpy(src, bound, 16);     // (127.0.0.11 too: Docker's name server is there)
            return 0;
        }
        memset(src, 0, 16);
        if (*v6)
            src[15] = 1;
        else
            src[0] = 127, src[3] = 1;
        return 0;
    }
    if (net_is_group(*v6, dst) && !sock->socket.net_emul_icmp) {
        struct net_vif_way way;
        int err = net_emul_way_many(sock, oif, *v6, dst, &way);
        if (err < 0)
            return err;
        if (!own && !way.has_src)
            return _EHOSTUNREACH;
        memcpy(src, own ? bound : way.src, 16);
        return 0;
    }
    int device = net_emul_way_device(sock, *v6, dst);
    if (device == 0 && oif != NET_NS_LO_INDEX)
        device = oif;
    const struct net_vif_ask ask = {.oif = device, .mark = sock->socket.so_mark, .uid = current != NULL ? current->euid : 0};
    struct net_vif_hop hop;
    int err = net_vif_hop(ns, *v6, dst, &ask, &hop);
    if (err < 0)
        return err;
    if (!hop.has_src)
        return _EHOSTUNREACH;
    memcpy(src, hop.src, 16);
    if (own && !net_emul_bytes_loopback(*v6, bound))
        memcpy(src, bound, 16);
    return 0;
}

// A connect: the far end is `dst` (with the port connect named), and the
// socket's own address, if it was bound to the wildcard, is the one it
// leaves from -- what getsockname says after a connect on Linux.
void net_emul_connected(struct fd *sock, bool v6, const uint8_t *src, const uint8_t *dst) {
    sock->socket.net_emul_peer_set = true;
    sock->socket.net_emul_peer_v6 = v6;
    memcpy(sock->socket.net_emul_peer_addr, dst, 16);
    uint8_t bound[16];
    static const uint8_t zero[16];
    if (sock->socket.bind_deferred) {
        net_emul_addr_bytes(sock->socket.deferred_addr, bound);
        if (memcmp(bound, zero, 16) != 0)
            return;
        uint16_t port = ((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port;
        uint_t len = 0;
        net_emul_write_addr(sock, sock->socket.deferred_addr, &len, v6, src, port);
        sock->socket.deferred_addr_len = (socklen_t) len;
        sock->socket.net_emul_src_filled = true;
    }
}

// connect() to AF_UNSPEC: no far end, and no address of its own but one it was bound
// to. glibc's getaddrinfo asks one socket the way to an IPv6 address and then to an
// IPv4 one, and aborts the program when the second answer is the first.
void net_emul_disconnected(struct fd *sock) {
    sock->socket.net_emul_dest_port = 0;
    // (Linux's UDP forgets its link too, whoever said it: __udp_disconnect.)
    if (sock_net_emul_dgram(sock) && sock->socket.so_bindtodevice[0] != '\0')
        (void) net_emul_bind_device(sock, 0);
    if (!sock->socket.net_emul_src_filled || !sock->socket.bind_deferred)
        return;
    static const uint8_t zero[16];
    uint16_t port = ((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port;
    uint_t len = 0;
    net_emul_write_addr(sock, sock->socket.deferred_addr, &len, sock->socket.domain == AF_INET6_, zero, port);
    sock->socket.deferred_addr_len = (socklen_t) len;
    sock->socket.net_emul_src_filled = false;
}

// Record on `sock`'s own binding where its traffic is going.
static void net_emul_note_route(const struct fd *sock, bool v6, const uint8_t *src, const uint8_t *dst, int iif, uint8_t ttl) {
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_by_id_locked(sock->socket.net_emul_id);
    if (entry != NULL) {
        entry->route_set = true;
        entry->iif = iif;
        entry->ttl = ttl;
        entry->route_v6 = v6;
        memcpy(entry->src, src, 16);
        memcpy(entry->dst, dst, 16);
    }
    unlock(&net_emul_lock);
}

// To everybody on a link only a socket sends that said it would (SO_BROADCAST).
bool sock_may_broadcast(const struct fd *sock, const uint8_t *dst) {
    static const uint8_t none[4];
    int on = 0;
    socklen_t len = sizeof(on);
    return (dst[0] & 0xf0) == 224 || memcmp(dst, none, 4) == 0 ||
        getsockopt(sock->real_fd, SOL_SOCKET, SO_BROADCAST, &on, &len) < 0 || on != 0;
}

// A destination, given as a host-format inet address, as the host address of the
// binding it comes to: `addr` is rewritten in place. ENETUNREACH with no route;
// EHOSTUNREACH when the route reaches nobody who has it; ECONNREFUSED when nothing
// there is bound to the port; or what the packet filter says. A socket that has no
// port of its own yet is given one first. 1 when what it comes to is no binding: it is
// for the caller to hand to the stack then, with `path`.
int net_emul_dest(struct fd *sock, void *addr, uint_t *addr_len, bool connecting, int oif, struct net_fwd_path *path) {
    const struct sockaddr *sa = addr;
    if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
        return _EAFNOSUPPORT;
    bool v6;
    uint8_t src[16], dst[16];
    if (oif == 0)
        oif = net_emul_scope(addr);
    int err = net_emul_route(sock, addr, oif, &v6, src, dst);
    if (err < 0)
        return err;
    uint16_t port = ((const struct sockaddr_in *) sa)->sin_port;
    if (!sock->socket.net_emul_bound) {
        err = net_emul_bind_port(sock, 0, true);
        if (err < 0)
            return err;
    }
    const bool dgram = sock_net_emul_dgram(sock);
    *path = (struct net_fwd_path) {.from = {
        .ns = sock->socket.net_ns, .v6 = v6, .dport = port, .ttl = sock_ttl(sock, v6) ?: 64,
        .sport = ((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port,
    }};
    memcpy(path->from.src, src, 16);
    memcpy(path->from.dst, dst, 16);
    struct net_vif_way way;
    if (dgram && net_emul_for_many(sock->socket.net_ns, v6, dst) && net_emul_way_many(sock, oif, v6, dst, &way) == 0) {
        const bool group = net_is_group(v6, dst);
        if (!group && !sock_may_broadcast(sock, dst))
            return _EACCES;
        if (group)
            path->from.ttl = sock_mcast_ttl(sock, v6);
        const struct net_fwd_who sender = net_fwd_own(sock->socket.so_mark, way.oif);
        err = connecting ? 0 : net_fwd_many(path, &sender);
        if (err == 1 && group) {
            path->no_loop = !sock_mcast_loops(sock, v6);
            path->stays = path->from.ttl == 0;
        }
        if (err != 0)
            return err;
    }
    if (dgram && net_stack_udp_known(path))
        return 1;
    const int device = net_emul_way_device(sock, v6, dst);
    const struct net_fwd_who who = net_fwd_own(sock->socket.so_mark, device != 0 || net_emul_bytes_loopback(v6, dst) ? device : oif);
    err = net_fwd_walk(path, dgram ? IPPROTO_UDP : IPPROTO_TCP, &who);
    if (err < 0)
        return err;
    if (connecting)
        net_emul_connected(sock, v6, src, dst);
    if (path->kind != NET_FWD_NS || (dgram && path->translated))
        return 1;
    const struct net_stack_ends *ends = &path->ends;
    net_emul_note_route(sock, v6, ends->src, ends->dst, ends->oif, ends->ttl);
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_find_locked(ends->ns, dgram, ends->dport, v6, false, ends->dst, ends->oif);
    uint32_t id = entry != NULL ? entry->id : 0;
    unlock(&net_emul_lock);
    if (entry == NULL) {
        path->told = true;
        memcpy(path->teller, dst, 16);
        return _ECONNREFUSED;
    }
    return net_emul_host_addr(id, addr, addr_len);
}

// ---- for the stack behind a tun (fs/sock/net_emul_far.h) ---------------------

static bool net_emul_found(const struct net_namespace *ns, bool dgram, bool v6, const uint8_t *dst, uint16_t port, int iif,
        struct sockaddr_un *un, uint_t *len) {
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_find_locked(ns, dgram, port, v6, false, dst, iif);
    uint32_t id = entry != NULL && (dgram || entry->listening) ? entry->id : 0;
    unlock(&net_emul_lock);
    return id != 0 && net_emul_host_addr(id, un, len) >= 0;
}

bool net_emul_listener(const struct net_namespace *ns, bool v6, const uint8_t *dst, uint16_t port, int iif,
        struct sockaddr_un *un, uint_t *len) {
    return net_emul_found(ns, false, v6, dst, port, iif, un, len);
}

bool net_emul_dgram_binding(const struct net_namespace *ns, bool v6, const uint8_t *dst, uint16_t port, int iif,
        struct sockaddr_un *un, uint_t *len) {
    return net_emul_found(ns, true, v6, dst, port, iif, un, len);
}

int net_emul_dgram_hearers(const struct net_namespace *ns, bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, int iif,
        struct net_hearer **hearers) {
    int count = 0, room = 0;
    struct net_emul_bind *bind;
    *hearers = NULL;
    lock(&net_emul_lock, 0);
    if (list_null(&net_emul_binds))
        list_init(&net_emul_binds);
    list_for_each_entry(&net_emul_binds, bind, links) {
        if (bind->gone || bind->ns != ns || !bind->dgram || bind->port != port || (bind->device != 0 && bind->device != iif) ||
                !((bind->v6 == v6 && net_emul_bind_takes(bind, v6, dst)) || (!v6 && bind->dual)) ||
                (net_is_group(v6, dst) && !sock_mcast_takes(bind->sock, v6, iif, dst, from)))
            continue;
        if (count == room) {
            struct net_hearer *more = realloc(*hearers, (size_t) (room = room * 2 + 4) * sizeof(*more));
            if (more == NULL)
                break;
            *hearers = more;
        }
        if (net_emul_host_addr(bind->id, (struct sockaddr_un *) &(*hearers)[count].at, &(*hearers)[count].len) >= 0)
            count++;
    }
    unlock(&net_emul_lock);
    if (count == 0) {
        free(*hearers);
        *hearers = NULL;
    }
    return count;
}

void net_emul_listening(const struct fd *sock) {
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_by_id_locked(sock->socket.net_emul_id);
    if (entry != NULL)
        entry->listening = true;
    unlock(&net_emul_lock);
}

int net_emul_far_bind(bool v6, const uint8_t *addr, uint16_t port, const uint8_t *to, int iif, uint8_t ttl,
        uint32_t *id, struct sockaddr_un *un, uint_t *len) {
    struct net_emul_bind *entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
        return _ENOMEM;
    entry->v6 = entry->route_v6 = v6;
    entry->port = port;
    entry->id = unix_socket_next_id();
    entry->iif = iif;
    entry->ttl = ttl;
    entry->route_set = true;
    memcpy(entry->src, addr, 16);
    memcpy(entry->dst, to, 16);
    *id = entry->id;
    int err = net_emul_host_addr(entry->id, un, len);
    if (err < 0) {
        free(entry);
        return err;
    }
    lock(&net_emul_lock, 0);
    if (list_null(&net_emul_binds))
        list_init(&net_emul_binds);
    // (Last, where a search for a socket's binding gets to them last.)
    list_add_tail(&net_emul_binds, &entry->links);
    unlock(&net_emul_lock);
    return 0;
}

void net_emul_far_release(uint32_t id) {
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_by_id_locked(id);
    if (entry != NULL)
        list_remove(&entry->links);
    unlock(&net_emul_lock);
    free(entry);
}

int net_emul_fresh_addr(struct sockaddr_un *un, uint_t *len) {
    return net_emul_host_addr(unix_socket_next_id(), un, len);
}

void net_emul_dgram_error(const struct net_namespace *ns, bool v6, const uint8_t *src, uint16_t sport,
        const uint8_t *dst, uint16_t dport, const struct net_said *said) {
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_find_locked(ns, true, sport, v6, false, src, -1);
    struct fd *sock = entry != NULL ? entry->sock : NULL;
    const bool there = sock != NULL && sock->socket.net_emul_peer_set && sock->socket.net_emul_dest_port == dport &&
        sock->socket.net_emul_peer_v6 == v6 && memcmp(sock->socket.net_emul_peer_addr, dst, v6 ? 16 : 4) == 0;
    if (sock != NULL && (there || !sock->socket.net_emul_peer_set))
        sock_told(sock, v6, dst, dport, said, there);
    unlock(&net_emul_lock);
}

bool sock_connect_timeout(const struct fd *sock, struct timespec *timeout) {
    struct timeval limit = {0};
    socklen_t len = sizeof(limit);
    if (getsockopt(sock->real_fd, SOL_SOCKET, SO_SNDTIMEO, &limit, &len) < 0 ||
            (limit.tv_sec == 0 && limit.tv_usec == 0))
        return false;
    timeout->tv_sec = limit.tv_sec;
    timeout->tv_nsec = limit.tv_usec * 1000;
    return true;
}

// The binding a host address is of: the last run of digits of its path
// (unix_host_sun_path), or 0.
uint32_t net_emul_id_of(const void *addr, uint_t addr_len) {
    const struct sockaddr_un *un = addr;
    if (addr_len <= offsetof(struct sockaddr_un, sun_path) || un->sun_family != AF_UNIX)
        return 0;
    char path[sizeof(un->sun_path) + 1];
    size_t path_len = addr_len - offsetof(struct sockaddr_un, sun_path);
    if (path_len > sizeof(un->sun_path))
        path_len = sizeof(un->sun_path);
    memcpy(path, un->sun_path, path_len);
    path[path_len] = '\0';
    size_t end = strlen(path), start = end;
    while (start > 0 && path[start - 1] >= '0' && path[start - 1] <= '9')
        start--;
    return start < end ? (uint32_t) strtoul(path + start, NULL, 10) : 0;
}

// The other way: an address the host reported for the far end (its binding's
// path, or nothing for one with no name) as the loopback address and port it
// is in the namespace, in host format and in `sock`'s own family.
void net_emul_from_host(const struct fd *sock, void *addr, uint_t *addr_len) {
    uint16_t port = 0;
    bool route_set = false, route_v6 = false;
    int iif = 0;
    uint8_t src[16], dst[16];
    uint32_t id = net_emul_id_of(addr, *addr_len);
    if (id != 0) {
        lock(&net_emul_lock, 0);
        struct net_emul_bind *entry = net_emul_by_id_locked(id);
        if (entry != NULL) {
            port = entry->port;
            route_set = entry->route_set;
            route_v6 = entry->route_v6;
            iif = entry->iif;
            memcpy(src, entry->src, 16);
            memcpy(dst, entry->dst, 16);
        }
        unlock(&net_emul_lock);
        // (What never left came by the link that has the address.)
        if (route_set && route_v6 && iif <= NET_NS_LO_INDEX && net_is_link_scope(src))
            iif = net_vif_local_index(sock->socket.net_ns, true, dst);
    }
    // Where it sent from: loopback in the socket's family, until that is known.
    if (!route_set || (route_v6 && sock->socket.domain != AF_INET6_)) {
        route_v6 = sock->socket.domain == AF_INET6_;
        memset(src, 0, 16);
        if (route_v6)
            src[15] = 1;
        else
            src[0] = 127, src[3] = 1;
    }
    net_emul_write_addr(sock, addr, addr_len, route_v6, src, port);
    inet_write_scope(addr, iif);
}

// The address the far end (named by the host address the host gave) last
// sent to: an accepted connection's own address. false when it is not known.
bool net_emul_peer_dst(const void *addr, uint_t addr_len, bool *v6, uint8_t dst[16]) {
    uint32_t id = net_emul_id_of(addr, addr_len);
    if (id == 0)
        return false;
    bool found = false;
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_by_id_locked(id);
    if (entry != NULL) {
        found = entry->route_set;
        *v6 = entry->route_v6;
        memcpy(dst, entry->dst, 16);
    }
    unlock(&net_emul_lock);
    return found;
}

bool net_emul_dgram_to(const struct fd *sock, const void *addr, uint_t addr_len, bool *v6, uint8_t dst[16],
        uint8_t local[16], int *ifindex, int32_t *ttl) {
    uint32_t id = net_emul_id_of(addr, addr_len);
    if (id == 0)
        return false;
    bool found = false, own = false;
    int iif = 0;
    uint8_t from[16] = {0};
    lock(&net_emul_lock, 0);
    struct net_emul_bind *entry = net_emul_by_id_locked(id);
    if (entry != NULL && entry->route_set) {
        found = true;
        own = entry->ns == sock->socket.net_ns;
        iif = entry->iif;
        *ttl = entry->ttl != 0 ? entry->ttl : 64;
        *v6 = entry->route_v6;
        memcpy(dst, entry->dst, 16);
        memcpy(from, entry->src, 16);
    }
    unlock(&net_emul_lock);
    // (What a namespace sends itself comes in by its loopback, whatever the address.)
    if (own && *v6 && net_is_link_scope(dst))
        own = false, iif = iif <= NET_NS_LO_INDEX ? 0 : iif;
    *ifindex = !found || own || net_emul_bytes_loopback(*v6, dst) ? NET_NS_LO_INDEX :
        iif != 0 ? iif : net_vif_local_index(sock->socket.net_ns, *v6, dst);
    // The address to answer from: that one, unless it was sent to more than one of us.
    memcpy(local, dst, 16);
    if (found && net_emul_for_many(sock->socket.net_ns, *v6, dst))
        net_vif_source(sock->socket.net_ns, *ifindex, *v6, from, local);
    return found;
}

// ---- The two ends of a TCP connection
//
// The host's AF_UNIX stream carries the bytes, and has fewer states than TCP. An
// end whose peer has closed may still write on TCP, and is told of it by the
// reset that comes back; it is hung up only when both directions are done; and a
// peer that closes with bytes unread, or with SO_LINGER at 0, resets it. So the
// ends know of each other, by the number of the client's binding, which both can
// tell: the client has it, and the accepted socket reads it off its peer's path.
struct net_emul_pair {
    uint32_t id;
    struct fd *ends[2];     // NULL: not here yet, or closed
    bool was[2];            // here once
    uint32_t listener;      // the binding it was made to
    struct list links;
};
static lock_t net_emul_pairs_lock = LOCK_INITIALIZER;
static struct list net_emul_pairs;

static struct net_emul_pair *net_emul_pair_find_locked(uint32_t id) {
    struct net_emul_pair *pair;
    if (!list_null(&net_emul_pairs)) {
        list_for_each_entry(&net_emul_pairs, pair, links) {
            if (pair->id == id)
                return pair;
        }
    }
    return NULL;
}

void net_emul_paired(struct fd *sock, uint32_t id, int end, uint32_t listener) {
    if (id == 0)
        return;
    lock(&net_emul_pairs_lock, 0);
    struct net_emul_pair *pair = net_emul_pair_find_locked(id);
    if (pair == NULL && (pair = calloc(1, sizeof(*pair))) != NULL) {
        pair->id = id;
        if (list_null(&net_emul_pairs))
            list_init(&net_emul_pairs);
        list_add(&net_emul_pairs, &pair->links);
    }
    if (pair != NULL) {
        pair->ends[end] = sock;
        pair->was[end] = true;
        if (listener != 0)
            pair->listener = listener;
        sock->socket.net_emul_pair = id;
    }
    unlock(&net_emul_pairs_lock);
}

static void net_emul_reset_locked(struct fd *sock) {
    if (sock != NULL && !atomic_load(&sock->socket.net_emul_reset)) {
        sock->socket.host_connect_error = ECONNRESET;
        atomic_store(&sock->socket.net_emul_reset, true);
    }
}

// It listens no more, and whoever it had yet to accept is reset. Before the host's is
// closed, as below.
void net_emul_unlisten(struct fd *sock) {
    if (!sock->socket.listening || !sock->socket.net_emul_bound)
        return;
    lock(&net_emul_pairs_lock, 0);
    struct net_emul_pair *pair;
    if (!list_null(&net_emul_pairs)) {
        list_for_each_entry(&net_emul_pairs, pair, links) {
            if (pair->listener == sock->socket.net_emul_id && !pair->was[1])
                net_emul_reset_locked(pair->ends[0]);
        }
    }
    unlock(&net_emul_pairs_lock);
}

// Before the host socket is closed, so that whoever that wakes finds it so. `broken`:
// with a reset, whatever there is to read.
void net_emul_unpaired(struct fd *sock, bool broken) {
    if (sock->socket.net_emul_pair == 0)
        return;
    int unread = 0;
    struct linger linger = {0};
    socklen_t len = sizeof(linger);
    (void) ioctl(sock->real_fd, FIONREAD, &unread);
    (void) getsockopt(sock->real_fd, SOL_SOCKET, SO_LINGER, &linger, &len);
    const bool reset = broken || unread > 0 || (linger.l_onoff && linger.l_linger == 0);
    lock(&net_emul_pairs_lock, 0);
    struct net_emul_pair *pair = net_emul_pair_find_locked(sock->socket.net_emul_pair);
    if (pair != NULL) {
        const int end = pair->ends[1] == sock;
        struct fd *other = pair->ends[!end];
        pair->ends[end] = NULL;
        if (reset)
            net_emul_reset_locked(other);
        if (other == NULL) {
            list_remove(&pair->links);
            free(pair);
        }
    }
    unlock(&net_emul_pairs_lock);
    sock->socket.net_emul_pair = 0;
}

// What the other end has done: closed, or what it asked shutdown for.
static bool net_emul_pair_far(struct fd *sock, uint8_t *shut) {
    bool gone = false;
    *shut = 0;
    lock(&net_emul_pairs_lock, 0);
    struct net_emul_pair *pair = net_emul_pair_find_locked(sock->socket.net_emul_pair);
    if (pair != NULL) {
        const int far = pair->ends[1] != sock;
        gone = pair->ends[far] == NULL && pair->was[far];
        if (pair->ends[far] != NULL)
            *shut = atomic_load(&pair->ends[far]->socket.shut);
    }
    unlock(&net_emul_pairs_lock);
    return gone;
}

// Is it closed, as TCP has it: reset, or finished in both directions?
bool net_emul_pair_over(struct fd *sock) {
    if (sock->socket.net_emul_pair == 0)
        return false;
    if (atomic_load(&sock->socket.net_emul_reset))
        return true;
    uint8_t shut;
    return (atomic_load(&sock->socket.shut) & 2) && (net_emul_pair_far(sock, &shut) || (shut & 2));
}

int net_emul_pair_poll(struct fd *sock, int types) {
    uint8_t far;
    const uint8_t own = atomic_load(&sock->socket.shut);
    const bool gone = net_emul_pair_far(sock, &far), reset = atomic_load(&sock->socket.net_emul_reset);
    const bool ended = reset || gone || (far & 2);
    types &= ~(POLL_HUP | POLL_RDHUP | POLL_PRI | POLL_ERR);
    if (ended || (own & 1))
        types |= POLL_READ | POLL_RDHUP;
    // (With nobody to read it, a write is taken and lost, and never waits.)
    if (ended ? reset || gone || (own & 2) : (own & 2) || (far & 1))
        types |= POLL_WRITE;
    if (reset || (ended && (own & 2)))
        types |= POLL_HUP;
    if (sock->socket.host_connect_error != 0)
        types |= POLL_ERR;
    return types;
}

// A write the host refused as having no reader. TCP takes it: the other end's
// answer to the first is the reset that later ones are told of, and one that is
// only not reading says nothing.
bool net_emul_pair_takes(struct fd *sock, int error) {
    if (error != EPIPE || sock->socket.net_emul_pair == 0 || atomic_load(&sock->socket.net_emul_reset) ||
            (atomic_load(&sock->socket.shut) & 2))
        return false;
    uint8_t shut;
    if (!net_emul_pair_far(sock, &shut))
        return (shut & 1) != 0;
    atomic_store(&sock->socket.net_emul_reset, true);
    poll_wakeup_for_host(sock, POLL_HUP);
    return true;
}

// Where a send on such a socket goes. `addr` holds the destination the
// caller gave (host-format inet) when `have_addr`, and is where the host
// destination is left for NET_EMUL_TO_ADDR. A stream ignores an address: it is
// connected. A datagram goes to the address given, or to the one connect()
// recorded; one for a port nobody in the namespace is bound to is dropped:
// reported sent and gone, as UDP's are. One that leaves the private namespaces,
// or is changed on its way, is for net_stack_udp_path.
int net_emul_send_dest(struct fd *sock, bool have_addr, void *addr, uint_t *addr_len, int oif,
        enum net_emul_to *to, struct net_fwd_path *path) {
    *to = NET_EMUL_TO_PEER;
    if (!sock_net_emul_dgram(sock))
        return 0;
    // What became of an earlier one (net_emul_dgram_error) is said first.
    int pending = sock_take_pending_error(sock);
    if (pending != 0)
        return pending;
    if (!have_addr) {
        if (sock->socket.net_emul_dest_port == 0)
            return _EDESTADDRREQ;
        uint8_t lo4[16] = {127, 0, 0, 1};
        bool v6 = sock->socket.net_emul_peer_set && sock->socket.net_emul_peer_v6;
        net_emul_write_addr(sock, addr, addr_len, v6,
                sock->socket.net_emul_peer_set ? sock->socket.net_emul_peer_addr : lo4,
                sock->socket.net_emul_dest_port);
    }
    int err = net_emul_dest(sock, addr, addr_len, false, oif, path);
    // (Nobody with the address, across a veth: gone, as UDP's are.)
    if (err == _ECONNREFUSED || err == _EHOSTUNREACH || err == _ETIMEDOUT) {
        *to = NET_EMUL_TO_NOBODY;
        return 0;
    }
    if (err < 0)
        return err;
    *to = err == 1 ? NET_EMUL_TO_STACK : NET_EMUL_TO_ADDR;
    return 0;
}

// ---- ICMP on a private network namespace's loopback -------------------------
//
// `ping 127.0.0.1` in a sandbox. A raw ICMP (or ICMPv6) socket there is a
// host AF_UNIX datagram pair: the guest reads one end, and what it sends is
// answered here into the other. An echo request to a loopback address, once
// "lo" is up, comes back twice, as it does on Linux, where a raw socket hears
// everything its protocol carries on the interface: the request itself, and
// the reply to it. IPv4 arrives under an IP header, IPv6 without one, and an
// ICMPv6 message leaves with the checksum the kernel fills in. Anything else
// sent is carried nowhere. Measured on Linux 6.12 in `unshare -r -n`.
//
// A datagram ICMP socket ("ping socket") sends echo requests alone and hears
// only the replies to them, by the id the kernel gives it, which is what its
// address has for a port. A new network namespace's ping_group_range admits
// nobody to one, on Linux too (sysctl_ping_allowed).

static uint16_t net_emul_checksum(const uint8_t *data, size_t len, uint32_t sum) {
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += (uint32_t) data[i] << 8 | data[i + 1];
    if (len & 1)
        sum += (uint32_t) data[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t) ~sum;
}

// (An ICMPv6 checksum covers the addresses it goes between: `src` and `dst`.)
void net_emul_icmp_set_checksum(uint8_t *msg, size_t len, bool v6, const uint8_t *src, const uint8_t *dst) {
    msg[2] = msg[3] = 0;
    uint32_t pseudo = 0;
    if (v6) {
        // The addresses, the length, and the next header (58).
        for (int i = 0; i < 16; i += 2)
            pseudo += ((uint32_t) src[i] << 8 | src[i + 1]) + ((uint32_t) dst[i] << 8 | dst[i + 1]);
        pseudo += (uint32_t) (len >> 16) + (uint32_t) (len & 0xffff) + IPPROTO_ICMPV6;
    }
    uint16_t sum = net_emul_checksum(msg, len, pseudo);
    msg[2] = (uint8_t) (sum >> 8);
    msg[3] = (uint8_t) sum;
}

static bool net_emul_icmp_unwanted(const struct fd *sock, uint8_t type) {
    if (sock->socket.domain == AF_INET6_)
        return sock->socket.icmp6_filter_valid &&
            (sock->socket.icmp6_filter[type >> 5] & (1u << (type & 31))) != 0;
    return type < 32 && (sock->socket.net_emul_icmp_filter & (1u << type)) != 0;
}

// The ICMP sockets there are: the one that took its id last comes first, and of
// two ping sockets with the same id is the one that hears it.
static lock_t icmp_socks_lock = LOCK_INITIALIZER;
static struct list icmp_socks = LIST_INITIALIZER(icmp_socks);

bool net_emul_is_ping(const struct fd *sock) {
    return sock->socket.net_emul_icmp && sock->socket.type == SOCK_DGRAM_;
}

void net_emul_icmp_hold(bool begin) {
    if (begin)
        lock(&icmp_socks_lock, 0);
    else
        unlock(&icmp_socks_lock);
}

void net_emul_icmp_open(struct fd *sock) {
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring == NULL)
        return;
    lock_init(&ring->lock, "icmp_from\0");
    ring->sock = sock;
    lock(&icmp_socks_lock, 0);
    list_add(&icmp_socks, &ring->links);
    unlock(&icmp_socks_lock);
}

void net_emul_icmp_close(struct fd *sock) {
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring != NULL) {
        lock(&icmp_socks_lock, 0);
        list_remove(&ring->links);
        unlock(&icmp_socks_lock);
        pthread_mutex_destroy(&ring->lock.m);
    }
    close(sock->socket.net_emul_icmp_fd);
    free(ring);
    sock->socket.net_emul_icmp_from = NULL;
    sock->socket.net_emul_icmp = false;
}

static bool icmp_id_taken_locked(uint16_t id) {
    struct net_emul_icmp_from *ring;
    list_for_each_entry(&icmp_socks, ring, links)
        if (ring->id == id)
            return true;
    return false;
}

void net_emul_icmp_named(struct fd *sock, uint16_t id) {
    static uint16_t next;
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring == NULL)
        return;
    lock(&icmp_socks_lock, 0);
    if (net_emul_is_ping(sock) && ring->id == 0) {
        for (unsigned tries = 0; id == 0 && tries <= UINT16_MAX; tries++) {
            uint16_t one = htons(++next);
            if (one != 0 && !icmp_id_taken_locked(one))
                id = one;
        }
        ring->id = id;
        list_remove(&ring->links);
        list_add(&icmp_socks, &ring->links);
    }
    static const uint8_t none[16];
    ring->here_set = false;
    if (sock->socket.bind_deferred) {
        net_emul_addr_bytes(sock->socket.deferred_addr, ring->here);
        ring->here_set = memcmp(ring->here, none, 16) != 0;
    }
    ring->peer_set = sock->socket.net_emul_dest_port != 0 && sock->socket.net_emul_peer_set;
    if (ring->peer_set)
        memcpy(ring->peer, sock->socket.net_emul_peer_addr, 16);
    id = ring->id;
    unlock(&icmp_socks_lock);
    if (!net_emul_is_ping(sock))
        return;
    // What getsockname says.
    if (!sock->socket.bind_deferred) {
        uint_t len = 0;
        net_emul_write_addr(sock, sock->socket.deferred_addr, &len, sock->socket.domain == AF_INET6_, none, id);
        sock->socket.deferred_addr_len = (socklen_t) len;
        sock->socket.bind_deferred = true;
    } else {
        ((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port = id;
    }
}

static bool net_emul_icmp_from_push(struct fd *sock, bool v6, const uint8_t *addr, uint8_t ttl) {
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring == NULL)
        return true;
    lock(&ring->lock, 0);
    bool room = ring->count < NET_EMUL_ICMP_FROM_MAX;
    if (room) {
        unsigned at = (ring->head + ring->count++) % NET_EMUL_ICMP_FROM_MAX;
        ring->from[at].v6 = v6;
        ring->from[at].ttl = ttl;
        memcpy(ring->from[at].addr, addr, 16);
    }
    unlock(&ring->lock);
    return room;
}

// (The newest one back off, when the message it was for was not queued.)
static void net_emul_icmp_from_unpush(struct fd *sock) {
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring == NULL)
        return;
    lock(&ring->lock, 0);
    if (ring->count > 0)
        ring->count--;
    unlock(&ring->lock);
}

// The sender of the message just received (or, peeking, of the one at the
// front): false when none is known.
bool net_emul_icmp_from_take(struct fd *sock, bool peek, bool *v6, uint8_t addr[16]) {
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring == NULL)
        return false;
    lock(&ring->lock, 0);
    bool have = ring->count > 0;
    if (have) {
        *v6 = ring->from[ring->head].v6;
        memcpy(addr, ring->from[ring->head].addr, 16);
        if (!peek) {
            ring->head = (ring->head + 1) % NET_EMUL_ICMP_FROM_MAX;
            ring->count--;
        }
    }
    unlock(&ring->lock);
    return have;
}

int net_emul_icmp_ttl(struct fd *sock) {
    struct net_emul_icmp_from *ring = sock->socket.net_emul_icmp_from;
    if (ring == NULL)
        return -1;
    lock(&ring->lock, 0);
    int ttl = ring->count > 0 ? ring->from[ring->head].ttl : -1;
    unlock(&ring->lock);
    return ttl;
}

// What a receive on such a socket reports as its sender: the message's
// source, port 0.
void net_emul_icmp_from_report(struct fd *sock, bool have, bool v6, const uint8_t *addr,
        void *out, uint_t *out_len) {
    uint8_t lo[16] = {0};
    if (!have) {
        v6 = sock->socket.domain == AF_INET6_;
        if (v6)
            lo[15] = 1;
        else
            lo[0] = 127, lo[3] = 1;
        addr = lo;
    }
    net_emul_write_addr(sock, out, out_len, v6, addr, 0);
}

// One message arriving at the socket: under an IP header for a raw IPv4 one,
// from `from` to `to` (16 bytes each; an IPv4 address in the first four).
static void net_emul_icmp_deliver(struct fd *sock, const uint8_t *msg, size_t len,
        const uint8_t *from_addr, const uint8_t *to_addr, uint8_t ttl, bool request) {
    if (net_emul_icmp_unwanted(sock, msg[0]))
        return;
    uint32_t from, to;
    memcpy(&from, from_addr, 4);
    memcpy(&to, to_addr, 4);
    static _Atomic unsigned next_ip_id = 1;
    size_t header = sock->socket.domain == AF_INET6_ || net_emul_is_ping(sock) ? 0 : 20;
    uint8_t *packet = malloc(header + len);
    if (packet == NULL)
        return;
    if (header != 0) {
        unsigned id = atomic_fetch_add(&next_ip_id, 1);
        size_t total = header + len;
        uint8_t ip[20] = {
            0x45, !request && (msg[0] == 3 || msg[0] == 11) ? 0xc0 : 0, (uint8_t) (total >> 8), (uint8_t) total,
            (uint8_t) (id >> 8), (uint8_t) id, request ? 0x40 : 0, 0,   // DF on what was sent
            ttl, IPPROTO_ICMP, 0, 0,
        };
        memcpy(ip + 12, &from, 4);
        memcpy(ip + 16, &to, 4);
        uint16_t sum = net_emul_checksum(ip, sizeof(ip), 0);
        ip[10] = (uint8_t) (sum >> 8);
        ip[11] = (uint8_t) sum;
        memcpy(packet, ip, sizeof(ip));
    }
    memcpy(packet + header, msg, len);
    const bool v6 = sock->socket.domain == AF_INET6_;
    struct net_stack_ends ends = {.v6 = v6, .oif = NET_NS_LO_INDEX};
    memcpy(ends.src, from_addr, v6 ? 16 : 4);
    memcpy(ends.dst, to_addr, v6 ? 16 : 4);
    const size_t most = dgram_filter_run(sock, &ends, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, packet, header + len);
    if (most == 0) {
        free(packet);
        return;
    }
    // (A full queue drops it, as a full receive buffer drops a packet.)
    if (net_emul_icmp_from_push(sock, v6, from_addr, ttl) &&
            send(sock->socket.net_emul_icmp_fd, packet, most < header + len ? most : header + len, MSG_DONTWAIT) < 0)
        net_emul_icmp_from_unpush(sock);
    free(packet);
}

// A message of `ns`: to every raw socket there, and a reply to an echo request
// to the ping socket that has its id.
static void net_emul_icmp_heard(const struct net_namespace *ns, bool v6, const uint8_t *msg, size_t len,
        const uint8_t *from, const uint8_t *to, uint8_t ttl, bool request) {
    uint16_t id = 0;
    if (len >= 8 && msg[0] == (v6 ? 129 : 0) && msg[1] == 0)
        memcpy(&id, msg + 4, 2);
    struct net_emul_icmp_from *ring;
    lock(&icmp_socks_lock, 0);
    list_for_each_entry(&icmp_socks, ring, links) {
        struct fd *sock = ring->sock;
        if (sock->socket.net_ns != ns || (sock->socket.domain == AF_INET6_) != v6 ||
                (ring->here_set && memcmp(ring->here, to, v6 ? 16 : 4) != 0))
            continue;
        if (!net_emul_is_ping(sock)) {
            if (!ring->peer_set || memcmp(ring->peer, from, v6 ? 16 : 4) == 0)
                net_emul_icmp_deliver(sock, msg, len, from, to, ttl, request);
        } else if (id != 0 && ring->id == id) {
            net_emul_icmp_deliver(sock, msg, len, from, to, ttl, request);
            id = 0;
        }
    }
    unlock(&icmp_socks_lock);
}

void net_said_refused(struct net_said *said, bool v6, const uint8_t *teller, const void *data, size_t len) {
    *said = (struct net_said) {.error = ECONNREFUSED, .final = true, .type = v6 ? 1 : 3, .code = v6 ? 4 : 3, .ttl = 64, .data = data, .len = len};
    memcpy(said->teller, teller, v6 ? 16 : 4);
}

void net_said_expired(struct net_said *said, bool v6, const uint8_t *teller, const void *data, size_t len) {
    *said = (struct net_said) {.error = EHOSTUNREACH, .type = v6 ? 3 : 11, .ttl = 64, .data = data, .len = len};
    memcpy(said->teller, teller, v6 ? 16 : 4);
}

void net_emul_undelivered(const struct net_stack_ends *from, uint8_t protocol, uint8_t ttl, const struct net_said *said) {
    if (from->ns == NULL)
        return;
    const bool v6 = from->v6, udp = protocol == IPPROTO_UDP;
    const size_t head = udp ? 8 : 0, len = said->len;
    uint8_t *whole = head + len > UINT16_MAX ? NULL : malloc(head + len);
    if (whole == NULL)
        return;
    if (udp) {
        const uint16_t size = htons((uint16_t) (head + len));
        memcpy(whole, &from->sport, 2);
        memcpy(whole + 2, &from->dport, 2);
        memcpy(whole + 4, &size, 2);
        memset(whole + 6, 0, 2);
    }
    memcpy(whole + head, said->data, len);
    size_t made = 0;
    uint8_t *packet = net_packet_make(v6, protocol, from->src, from->dst, ttl, NULL, whole, head + len, &made);
    free(whole);
    if (packet == NULL)
        return;
    // (As much of it as fits the smallest packet everybody takes.)
    uint8_t msg[8 + 1232] = {said->type, said->code};
    const uint32_t info = htonl(said->info);
    memcpy(msg + 4, &info, 4);
    const size_t part = made < (v6 ? 1232 : 548) ? made : v6 ? 1232 : 548, at = 8 + part;
    memcpy(msg + 8, packet, part);
    free(packet);
    net_emul_icmp_set_checksum(msg, at, v6, said->teller, from->src);
    net_packet_passes(from->ns, v6, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, said->teller, from->src, 0, said->ttl, msg, at);
    net_emul_icmp_heard(from->ns, v6, msg, at, said->teller, from->src, said->ttl, false);
    uint16_t id = 0;
    if (udp)
        net_emul_dgram_error(from->ns, v6, from->src, from->sport, from->dst, from->dport, said);
    else if (len >= 8 && memcpy(&id, (const uint8_t *) said->data + 4, 2))
        net_emul_icmp_error(from->ns, v6, id, from->dst, said);
}

bool net_lost_said(const struct net_fwd_path *path, const void *data, size_t len, struct net_said *said) {
    if (!path->told)
        return false;
    (path->expired ? net_said_expired : net_said_refused)(said, path->from.v6, path->teller, data, len);
    // (From beyond a router it comes back by it. What ran out did so at the first.)
    if (!path->expired && path->from.ttl != 0)
        said->ttl = (uint8_t) (64 - (path->from.ttl - path->ends.ttl));
    return true;
}

void net_emul_lost(const struct net_fwd_path *path, const void *data, size_t len) {
    struct net_said said;
    if (net_lost_said(path, data, len, &said))
        net_emul_undelivered(&path->from, IPPROTO_UDP, path->ends.ttl, &said);
}

void net_emul_icmp_arrived(const struct net_namespace *ns, bool v6, const uint8_t *msg, size_t len,
        const uint8_t *from, const uint8_t *to, uint8_t ttl) {
    net_emul_icmp_heard(ns, v6, msg, len, from, to, ttl, false);
}

void net_emul_icmp_error(const struct net_namespace *ns, bool v6, uint16_t id, const uint8_t *dst, const struct net_said *said) {
    struct net_emul_icmp_from *ring;
    lock(&icmp_socks_lock, 0);
    list_for_each_entry(&icmp_socks, ring, links) {
        struct fd *sock = ring->sock;
        const bool ping = net_emul_is_ping(sock), there = ring->peer_set && memcmp(ring->peer, dst, v6 ? 16 : 4) == 0;
        if (sock->socket.net_ns == ns && (sock->socket.domain == AF_INET6_) == v6 && (!ping || ring->id == id) &&
                (there || !ring->peer_set))
            sock_told(sock, v6, dst, 0, said, there);
    }
    unlock(&icmp_socks_lock);
}

// A send on such a socket: `dest` is the host-format address given, or NULL
// for a connected socket's. The length sent, or an error.
//
// Across a veth (fs/net_vif.h), and wherever else it comes to a namespace
// (fs/net_fwd.h), that one answers an echo request to
// an address it has, and only the reply comes back: the request went out on
// the link, where this socket does not hear it. To an address of its own
// links a namespace answers itself, as on its loopback. To one on a link
// where nobody has it, the request is sent and nothing comes back.
ssize_t net_emul_icmp_send(struct fd *sock, const void *data, size_t len, const void *dest) {
    const bool ping = net_emul_is_ping(sock);
    if (ping) {
        // An echo request and nothing else, by the socket's id.
        net_emul_icmp_named(sock, 0);
        const uint8_t *asked = data;
        if (len > UINT16_MAX)
            return _EMSGSIZE;
        if (len < 8 || asked[0] != (sock->socket.domain == AF_INET6_ ? 128 : 8) || asked[1] != 0)
            return _EINVAL;
        if (dest != NULL && sock->socket.domain == AF_INET_ && ((const struct sockaddr *) dest)->sa_family != AF_INET)
            return _EAFNOSUPPORT;
        if (dest != NULL && sock->socket.domain == AF_INET6_ &&
                (((const struct sockaddr *) dest)->sa_family != AF_INET6 ||
                 IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *) dest)->sin6_addr)))
            return _EINVAL;
    }
    if (dest == NULL && sock->socket.net_emul_dest_port == 0)
        return _EDESTADDRREQ;
    bool v6 = sock->socket.domain == AF_INET6_;
    struct sockaddr_in6 connected;
    if (dest == NULL) {
        uint8_t lo[16] = {0};
        if (v6)
            lo[15] = 1;
        else
            lo[0] = 127, lo[3] = 1;
        uint_t connected_len;
        net_emul_write_addr(sock, &connected, &connected_len,
                sock->socket.net_emul_peer_set ? sock->socket.net_emul_peer_v6 : v6,
                sock->socket.net_emul_peer_set ? sock->socket.net_emul_peer_addr : lo, 0);
        dest = &connected;
    }
    bool dest_v6;
    uint8_t src[16], dst[16];
    int err = net_emul_route(sock, dest, 0, &dest_v6, src, dst);
    if (err == _ENETUNREACH)
        return err;
    if (len < 8)
        return _EINVAL;
    if (len > 65507)
        return _EMSGSIZE;
    if (err < 0)
        return (ssize_t) len;
    struct net_fwd_path path = {.from = {.ns = sock->socket.net_ns, .v6 = dest_v6, .ttl = sock_ttl(sock, dest_v6) ?: 64}};
    memcpy(path.from.src, src, 16);
    memcpy(path.from.dst, dst, 16);
    if (ping)
        path.from.sport = ((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port;
    else
        memcpy(&path.from.sport, (const uint8_t *) data + 4, 2);
    const struct net_fwd_who who = net_fwd_own(sock->socket.so_mark, net_emul_way_device(sock, v6, dst));
    err = net_fwd_walk(&path, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, &who);
    if (err == _EPERM)
        return err;
    if (err < 0 && !path.told)
        return (ssize_t) len;
    uint8_t *msg = malloc(len);
    if (msg == NULL)
        return _ENOMEM;
    memcpy(msg, data, len);
    if (ping)
        memcpy(msg + 4, &((struct sockaddr_in *) sock->socket.deferred_addr)->sin_port, 2);
    // (The kernel fills an ICMPv6 checksum, and a ping socket's; an IPv4 one
    // is otherwise the sender's.)
    if (v6 || ping)
        net_emul_icmp_set_checksum(msg, len, v6, src, dst);
    const uint8_t protocol = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    net_packet_passes(path.from.ns, v6, protocol, src, dst, who.oif, 64, msg, len);
    if (err < 0) {
        struct net_said said;
        if (net_lost_said(&path, msg, len, &said))
            net_emul_undelivered(&path.from, protocol, path.ends.ttl, &said);
        free(msg);
        return (ssize_t) len;
    }
    // (Its answer is passed on as often as it was.)
    const uint8_t left = path.ends.ttl, back = (uint8_t) (64 - (path.from.ttl - left));
    uint8_t echo = v6 ? 128 : 8, reply = v6 ? 129 : 0;
    if (path.kind == NET_FWD_TUN || path.kind == NET_FWD_OUTSIDE) {
        // (The host takes echo requests only.)
        err = path.kind == NET_FWD_TUN || (msg[0] == echo && msg[1] == 0) ? net_stack_icmp_path(&path, msg, len) : 0;
        free(msg);
        return err < 0 ? err : (ssize_t) len;
    }
    if (path.kind == NET_FWD_NS)
        net_emul_icmp_heard(path.ends.ns, v6, msg, len, path.ends.src, path.ends.dst, left != 0 ? left : 64, true);
    if (msg[0] == echo) {
        msg[0] = reply;
        net_emul_icmp_set_checksum(msg, len, v6, dst, src);
        net_packet_passes(path.kind == NET_FWD_MAIN ? NULL : path.ends.ns, v6, protocol, dst, src, 0, 64, msg, len);
        net_emul_icmp_heard(sock->socket.net_ns, v6, msg, len, dst, src, back, false);
    }
    free(msg);
    return (ssize_t) len;
}

struct fd *sock_fd_adopt(int sock_fd, int domain, int type, int protocol) {
    struct fd *fd = adhoc_fd_create(&socket_fdops);
    if (fd == NULL)
        return NULL;
    // The namespace of whoever is making it (kernel/net_ns.h).
    fd->socket.net_ns = net_ns_retain(current_net_ns());
    fd->socket.landlock = landlock_retain(landlock_current());
    fd->stat.mode = S_IFSOCK | 0777;
    // A socket's inode belongs to whoever created it. adhoc_fd_create zeroes
    // the whole statbuf, so this was uid 0 -- every socket in the system
    // looked root-owned, and an unprivileged process could not set the times
    // on a socket it had made itself: futimens answered EPERM where Linux
    // succeeds (measured on 6.12, where sockfs and pipefs carry the creator's
    // uid while the anon_inode family -- eventfd, epoll, timerfd, signalfd --
    // really is root-owned and really does answer EPERM). fs/pipe.c has always
    // done this; sockets were simply missed.
    //
    // The FILESYSTEM ids, as sock_alloc takes them (current_fsuid()), not the
    // real ones: a setuid program's socket is its effective user's, and that
    // owner is the uid column of /proc/net/tcp and ss (sock_uid). Measured on
    // 6.12 as root after setresuid(-1, 65534, -1): st_uid 65534, and 65534 in
    // /proc/net/tcp.
    fd->stat.uid = current->fsuid;
    fd->stat.gid = current->fsgid;
    // fd->type is set by generic_open for path-opened files; a socket() fd
    // never goes through that, so it was left 0 and every S_ISSOCK(fd->type)
    // test in the tree read false for an actual socket -- including the poll
    // layer's, which needs it to tell a half-close from a hangup, and the
    // inotify close notification, which Linux does not emit for sockets.
    fd->type = S_IFSOCK;
    fd->real_fd = sock_fd;
    fd->socket.domain = domain;
    fd->socket.type = type & SOCKET_TYPE_MASK;
    // SO_PROTOCOL reports the protocol the socket ACTUALLY speaks, which for
    // the usual socket(AF_INET, SOCK_STREAM, 0) form is the family/type
    // default rather than the 0 that was passed in. Storing the raw argument
    // meant every default-protocol socket reported 0, so a caller using
    // SO_PROTOCOL to find out what it had -- which is what the option is for
    // -- learned nothing. Resolved once, here, where the type is known.
    fd->socket.protocol = protocol;
    if (protocol == 0 && (domain == AF_INET_ || domain == AF_INET6_)) {
        switch (type & SOCKET_TYPE_MASK) {
            case SOCK_STREAM_: fd->socket.protocol = IPPROTO_TCP; break;
            case SOCK_DGRAM_:  fd->socket.protocol = IPPROTO_UDP; break;
        }
    }
    sock_init_emulation_defaults(fd);
    if (domain == AF_LOCAL_) {
        cond_init(&fd->socket.unix_got_peer);
        list_init(&fd->socket.unix_scm);
        unix_seqpacket_host_init(fd);
        unix_host_buffers_init(fd);
    }
    udp_host_buffers_init(fd);
    sock_debug_event("fd-create", fd, 0, 0);
    return fd;
}
