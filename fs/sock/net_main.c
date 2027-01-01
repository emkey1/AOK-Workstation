#include "fs/sock/sock_internal.h"
#include "fs/net_fwd.h"
#include "fs/net_nf.h"
#include "fs/net_stack.h"
#include "fs/net_packet.h"
#include "fs/sock/net_emul_far.h"
#include "fs/sock/net_main.h"

// ---- A tun beside the machine's own network ----------------------------------
//
// The initial network namespace is the host's: a socket there is one of the
// host's own, and what it sends the host carries. A tun or a tap there is ours,
// with its addresses and routes (fs/net_vif.c), and the host knows nothing of it.
// So whoever connects or sends has its routes looked at first (net_vif_way), and
// what is for a tun goes by the stack behind it (fs/net_stack.c).
//
// The guest's socket stays the host's, whichever way it goes: most of what is
// done with one (reading, waiting, options, shutting down) needs no second
// version for that. It is joined to the stack over the host's loopback. A TCP
// connection through a tun is a connection of its socket to one of the stack's
// there; a datagram that came in by a tun is sent on to its socket from a host
// socket that stands for whoever sent it (a "door"), and one that goes out is
// handed to the stack as it is sent. A socket bound to a tun's address is on the
// host's loopback, at a port of the host's choosing.
//
// What is left for this file is names: the host's say 127.0.0.1 where the guest's
// are the far end's address and its own. A socket has its own (`struct
// net_main_sock`), and `names` has those of the stack's ends, by their ports.
//
// Where one of ours goes, past the packet filter, is fs/net_fwd.c's to say; and once
// there are rules it says so of the others too, that a rule may send elsewhere.
//
// Locks: main_lock is a leaf but for a poll's, and fs/net_stack.c takes it with
// its own held.

#define PINGS_MAX 32
// The numbers of these on the host, which Darwin tells only those who ask for all
// of RFC 3542.
#if defined(__APPLE__)
#define HOST_IPV6_PKTINFO 46
#define HOST_IPV6_HOPLIMIT 47
#else
#define HOST_IPV6_PKTINFO IPV6_PKTINFO
#define HOST_IPV6_HOPLIMIT IPV6_HOPLIMIT
#endif
#define NAMES_HASH 256
// How long the name of an end that is gone is kept, for what came from it and
// has not been read.
#define NAME_KEPT_S 60
// How many of them have their port kept as well. One that has not is forgotten: the
// host may give the port to anybody, who would be taken for that end.
#define PORTS_KEPT 64

struct ping {
    bool used, arrived, v6;
    uint16_t id, seq;
    uint8_t far[16], local[16], ttl;
};

struct net_main_sock {
    struct list links;      // of those that can be reached
    struct fd *sock;
    uint32_t serial;        // its number, while it can be reached
    // Its names here, for one that is bound to a link's address or connected
    // through one; and has it a peer that way?
    bool bound, has_local, has_peer, v6;
    uint8_t local[16], peer[16];
    uint16_t local_port, peer_port;
    // One that can be reached: what it is bound to, and its port on the host.
    bool wildcard, v6only;
    bool elsewhere;         // connected on the host
    uint16_t port, host_port;
    bool host_addr_set, host_addr_v6;
    uint8_t host_addr[16];
    uint32_t door;          // that it is connected to
    uint16_t announced;     // the host port that a listener here will ask about
    bool announced_v6;
    struct ping *pings;     // PINGS_MAX, for an ICMP socket
    unsigned next_ping;
};

struct name {
    struct list links;
    struct net_main_ends ends;
    uint16_t host_port;
    bool over;
    time_t over_at;
    int fd;                 // that has the port when it is over, or -1
};

static lock_t main_lock = LOCK_INITIALIZER_NAMED("net_main");
static struct list reachable = LIST_INITIALIZER(reachable);
static uint32_t last_serial;
static struct list pingers = LIST_INITIALIZER(pingers);
static struct list names[NAMES_HASH];
static _Atomic int n_names;
static struct name *kept[PORTS_KEPT];      // the names with a descriptor
static unsigned next_kept;

static size_t addr_size(bool v6) {
    return v6 ? 16 : 4;
}

static bool addr_is(bool v6, const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, addr_size(v6)) == 0;
}

static bool addr_none(const uint8_t *a) {
    static const uint8_t none[16];
    return memcmp(a, none, 16) == 0;
}

static bool addr_loopback(bool v6, const uint8_t *a) {
    static const uint8_t lo6[16] = {[15] = 1};
    return v6 ? memcmp(a, lo6, 16) == 0 : a[0] == 127;
}

static void loopback_bytes(bool v6, uint8_t out[16]) {
    memset(out, 0, 16);
    if (v6)
        out[15] = 1;
    else
        out[0] = 127, out[3] = 1;
}

uint16_t net_main_port(const void *addr) {
    return ((const struct sockaddr_in *) addr)->sin_port;     // (IPv6's is in the same place)
}

void net_main_no_delay(int fd) {
    int on = 1;
    (void) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
}

bool net_main_is_loopback(const void *addr) {
    uint8_t bytes[16];
    const bool v6 = net_emul_addr_bytes(addr, bytes);
    return addr_loopback(v6, bytes);
}

bool net_main_has_index(unsigned index) {
    char name[NET_VIF_NAME_MAX > IF_NAMESIZE ? NET_VIF_NAME_MAX : IF_NAMESIZE];
    return net_vif_main_name(index, name) || if_indextoname(index, name) != NULL;
}

static bool sock_is_ours(const struct fd *sock) {
    return sock->socket.net_ns == NULL && sock->real_fd >= 0 &&
        (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_);
}

void net_main_loopback(bool v6, uint16_t port, struct sockaddr_storage *addr, uint_t *len) {
    uint8_t lo[16];
    loopback_bytes(v6, lo);
    memset(addr, 0, sizeof(*addr));
    inet_write_addr(v6 ? AF_INET6_ : AF_INET_, addr, len, v6, lo, port);
}

void net_main_loopback_for(const struct fd *sock, bool v6, uint16_t port, struct sockaddr_storage *addr, uint_t *len) {
    uint8_t lo[16];
    loopback_bytes(v6, lo);
    memset(addr, 0, sizeof(*addr));
    net_emul_write_addr(sock, addr, len, v6, lo, port);
}

// ---- the names of the stack's ends --------------------------------------------

static struct list *name_bucket(uint16_t port) {
    struct list *bucket = &names[(port ^ port >> 8) & (NAMES_HASH - 1)];
    if (list_null(bucket))
        list_init(bucket);
    return bucket;
}

static time_t now_s(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec;
}

static void name_free_locked(struct name *name) {
    list_remove(&name->links);
    if (name->fd >= 0) {
        close(name->fd);
        for (int i = 0; i < PORTS_KEPT; i++)
            if (kept[i] == name)
                kept[i] = NULL;
    }
    free(name);
    atomic_fetch_sub(&n_names, 1);
}

static struct name *name_find_locked(bool tcp, bool v6, uint16_t port) {
    struct name *name;
    list_for_each_entry(name_bucket(port), name, links)
        if (name->host_port == port && name->ends.tcp == tcp && name->ends.v6 == v6)
            return name;
    return NULL;
}

bool net_main_name(uint16_t host_port, const struct net_main_ends *ends) {
    static unsigned sweep;
    struct name *fresh = calloc(1, sizeof(*fresh));
    if (fresh == NULL)
        return false;
    fresh->ends = *ends;
    fresh->host_port = host_port;
    fresh->fd = -1;
    lock(&main_lock, 0);
    struct name *old = name_find_locked(ends->tcp, ends->v6, host_port);
    if (old != NULL)
        name_free_locked(old);
    list_add(name_bucket(host_port), &fresh->links);
    atomic_fetch_add(&n_names, 1);
    // Those that have been over for long enough, a few buckets at a time.
    const time_t now = now_s();
    for (int i = 0; i < 8; i++) {
        struct list *bucket = &names[sweep++ & (NAMES_HASH - 1)];
        struct name *name, *next;
        if (!list_null(bucket))
            list_for_each_entry_safe(bucket, name, next, links)
                if (name->over && now - name->over_at > NAME_KEPT_S)
                    name_free_locked(name);
    }
    unlock(&main_lock);
    return true;
}

// `fd` has the port, or is -1; it is closed when the name is forgotten.
void net_main_unname(bool tcp, bool v6, uint16_t host_port, int fd) {
    lock(&main_lock, 0);
    struct name *name = name_find_locked(tcp, v6, host_port);
    if (name != NULL && !name->over) {
        name->over = true;
        name->over_at = now_s();
        if (fd >= 0) {
            // (In turn, so it is the oldest that goes.)
            struct name **at = &kept[next_kept++ % PORTS_KEPT];
            if (*at != NULL)
                name_free_locked(*at);
            *at = name;
            name->fd = fd;
            fd = -1;
        }
    }
    unlock(&main_lock);
    if (fd >= 0)
        close(fd);
}

// The one a host address is of, if it is one of the stack's.
static bool name_of(bool tcp, const void *addr, struct net_main_ends *ends, bool take) {
    if (atomic_load(&n_names) == 0)
        return false;
    const struct sockaddr *sa = addr;
    if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
        return false;
    uint8_t bytes[16];
    const bool v6 = net_emul_addr_bytes(addr, bytes);
    if (!addr_loopback(v6, bytes))
        return false;
    lock(&main_lock, 0);
    struct name *name = name_find_locked(tcp, v6, net_main_port(addr));
    if (name != NULL && name->over && now_s() - name->over_at > NAME_KEPT_S) {
        name_free_locked(name);
        name = NULL;
    }
    if (name != NULL) {
        *ends = name->ends;
        if (take)
            name_free_locked(name);
    }
    unlock(&main_lock);
    return name != NULL;
}

// ---- the sockets ---------------------------------------------------------------

static struct net_main_sock *main_of(struct fd *sock, bool make) {
    struct net_main_sock *own = atomic_load(&sock->socket.net_main);
    if (own != NULL || !make)
        return own;
    own = calloc(1, sizeof(*own));
    if (own == NULL)
        return NULL;
    own->sock = sock;
    list_init(&own->links);
    struct net_main_sock *none = NULL;
    if (!atomic_compare_exchange_strong(&sock->socket.net_main, &none, own)) {
        free(own);
        return none;
    }
    return own;
}

// The port it has on the host, which it is given one of if it has none: on every
// address, so that it can still go anywhere. In network order, or 0.
static uint16_t host_port(struct fd *sock, struct sockaddr_storage *addr) {
    socklen_t len = sizeof(*addr);
    memset(addr, 0, sizeof(*addr));
    if (getsockname(sock->real_fd, (struct sockaddr *) addr, &len) < 0)
        return 0;
    if (net_main_port(addr) != 0)
        return net_main_port(addr);
    static const uint8_t none[16];
    uint_t size;
    net_emul_write_addr(sock, addr, &size, sock->socket.domain == AF_INET6_, none, 0);
    if (udp_host_bind(sock, addr, size) < 0)
        return 0;
    len = sizeof(*addr);
    return getsockname(sock->real_fd, (struct sockaddr *) addr, &len) < 0 ? 0 : net_main_port(addr);
}

void net_main_open(struct fd *sock) {
    if (!sock_is_ours(sock) || (sock->socket.type != SOCK_STREAM_ && !sock_is_udp(sock)))
        return;
    struct net_main_sock *own = main_of(sock, true);
    if (own == NULL)
        return;
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    if (getsockname(sock->real_fd, (struct sockaddr *) &addr, &len) < 0 || net_main_port(&addr) == 0)
        return;
    uint8_t bytes[16];
    const bool v6 = net_emul_addr_bytes(&addr, bytes), v6only = sock_host_v6only(sock);
    lock(&main_lock, 0);
    own->host_port = own->port = net_main_port(&addr);
    own->v6only = v6only;
    if (own->has_local) {
        own->port = own->local_port;
    } else if (sock->socket.inet_nat_bound) {
        // (fs/sock/nat.c: a port below 1024 is another on the host.)
        own->port = sock->socket.inet_nat_bound_port;
        own->wildcard = sock->socket.inet_nat_bound_addr == htonl(INADDR_ANY);
    } else {
        own->wildcard = addr_none(bytes);
    }
    if (own->serial == 0)
        own->serial = ++last_serial != 0 ? last_serial : ++last_serial;
    const uint16_t port = own->port;
    own->host_addr_set = !addr_none(bytes) && !addr_loopback(v6, bytes);
    own->host_addr_v6 = v6;
    memcpy(own->host_addr, bytes, 16);
    if (list_empty(&own->links))
        list_add_tail(&reachable, &own->links);
    unlock(&main_lock);
    net_stack_publish_port(port);
}

bool net_main_next_open(uint32_t after, struct net_main_open_port *open) {
    struct net_main_sock *own, *next = NULL;
    lock(&main_lock, 0);
    list_for_each_entry(&reachable, own, links)
        if (own->serial > after && !own->has_peer && !own->elsewhere && (next == NULL || own->serial < next->serial))
            next = own;
    if (next != NULL) {
        *open = (struct net_main_open_port) {.serial = next->serial, .tcp = next->sock->socket.type == SOCK_STREAM_, .port = next->port};
        open->any = next->wildcard && !next->has_local;
        open->v6 = next->has_local ? next->v6 : next->host_addr_v6;
        if (next->has_local)
            memcpy(open->addr, next->local, 16);
        else if (next->host_addr_set)
            memcpy(open->addr, next->host_addr, 16);
        else
            loopback_bytes(open->v6, open->addr);
    }
    unlock(&main_lock);
    return next != NULL;
}

int net_main_dup_open(uint32_t serial) {
    int fd = -1;
    struct net_main_sock *own;
    lock(&main_lock, 0);
    list_for_each_entry(&reachable, own, links)
        if (own->serial == serial) {
            socket_force_host_nonblock(own->sock);
            fd = dup(own->sock->real_fd);
            break;
        }
    unlock(&main_lock);
    return fd;
}

static uint32_t let_go_locked(struct net_main_sock *own) {
    uint32_t door = own->door;
    own->door = 0;
    if (own->announced != 0) {
        struct name *name = name_find_locked(true, own->announced_v6, own->announced);
        if (name != NULL && !name->over) {
            name->over = true;
            name->over_at = now_s();
        }
        own->announced = 0;
    }
    own->has_peer = false;
    if (!own->bound)
        own->has_local = false;
    return door;
}

void net_main_disconnected(struct fd *sock) {
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL)
        return;
    lock(&main_lock, 0);
    const uint32_t door = let_go_locked(own);
    own->elsewhere = false;
    unlock(&main_lock);
    if (door != 0)
        net_stack_door_close(door);
}

void net_main_connected(struct fd *sock) {
    // (One that is not known here is connected on the host, and nobody else's.)
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL)
        return;
    if (own->has_peer && list_empty(&own->links))
        net_main_open(sock);
    lock(&main_lock, 0);
    own->elsewhere = !own->has_peer;
    unlock(&main_lock);
}

void net_main_close(struct fd *sock) {
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL)
        return;
    if (own->serial != 0)
        net_stack_publish_yield(sock->socket.type == SOCK_STREAM_, own->port, own->serial);
    const uint16_t port = own->serial != 0 ? own->port : 0;
    lock(&main_lock, 0);
    const uint32_t door = let_go_locked(own);
    list_remove(&own->links);
    atomic_store(&sock->socket.net_main, NULL);
    unlock(&main_lock);
    if (door != 0)
        net_stack_door_close(door);
    free(own->pings);
    free(own);
    if (port != 0)
        net_stack_publish_port(port);
}

// Which link it is bound to (SO_BINDTODEVICE), 0 for none; false when that is one
// of the host's, and so is all it does.
static bool bound_link(const struct fd *sock, int *index) {
    *index = 0;
    if (sock->socket.so_bindtodevice[0] == '\0')
        return true;
    struct net_vif_info info;
    if (net_vif_get(NULL, 0, sock->socket.so_bindtodevice, &info) < 0)
        return false;
    *index = info.index;
    return true;
}

// The way to `dst`: 0 for one of ours, NET_MAIN_HOSTS, or why there is none.
// `src` is the address it is to leave from, if that is known, and is where it is
// left otherwise; `oif` the link it has to be, or 0.
static int main_way(const struct fd *sock, bool v6, const uint8_t *dst, uint8_t src[16], int oif, struct net_vif_way *way) {
    int index;
    if (addr_none(dst) || addr_loopback(v6, dst) || !bound_link(sock, &index))
        return NET_MAIN_HOSTS;
    if (sock->socket.domain == AF_INET6_ && !v6 && sock_host_v6only((struct fd *) sock))
        return NET_MAIN_HOSTS;
    const struct net_vif_ask ask = {
        .oif = oif != 0 ? oif : index != 0 || !net_is_group(v6, dst) ? index : sock_mcast_link((struct fd *) sock, v6), .mark = sock->socket.so_mark,
        .uid = current != NULL ? current->euid : 0, .src = addr_none(src) ? NULL : src,
    };
    int err = net_vif_way(NULL, v6, dst, &ask, way);
    if (way->host)
        return NET_MAIN_HOSTS;
    if (err < 0)
        return err;
    if (addr_none(src)) {
        if (way->local)
            memcpy(src, dst, 16);
        else if (way->has_src)
            memcpy(src, way->src, 16);
        else
            return _EHOSTUNREACH;
    }
    return 0;
}

// A socket that is bound or connected to an address of one link of ours is kept to it.
static void main_scope(struct fd *sock, const void *addr) {
    struct net_vif_info info;
    const int scope = net_emul_scope(addr);
    if (scope != 0 && sock->socket.so_bindtodevice[0] == '\0' && net_vif_get(NULL, scope, NULL, &info) == 0)
        snprintf(sock->socket.so_bindtodevice, sizeof(sock->socket.so_bindtodevice), "%s", info.name);
}

// The address it was bound to, if that is more than a port; and that port, if it
// has another on the host.
static void own_address(struct fd *sock, bool v6, const struct sockaddr_storage *host, uint8_t src[16], uint16_t *port) {
    struct net_main_sock *own = main_of(sock, false);
    memset(src, 0, 16);
    if (own != NULL && own->bound) {
        // (Heard at one that is for many, and not sent from there.)
        if (own->v6 == v6 && !net_emul_for_many(NULL, v6, own->local))
            memcpy(src, own->local, 16);
        *port = own->local_port;
        return;
    }
    if (sock->socket.inet_nat_bound)
        *port = sock->socket.inet_nat_bound_port;
    uint8_t bytes[16];
    if (net_emul_addr_bytes(host, bytes) == v6 && !addr_none(bytes) && !addr_loopback(v6, bytes))
        memcpy(src, bytes, 16);
}

// Whether there is anything here that is not the host's alone.
static bool main_has(void) {
    return net_vif_main() || net_nf_any(NULL, NET_NF_OUTPUT) || net_nf_any(NULL, NET_NF_INPUT);
}

// Whether the rules have anything to say of what goes by the host. (A datagram is let in
// by who hears it, and a connection that will not be is not made.)
static bool main_asks(bool tcp) {
    return net_nf_any(NULL, NET_NF_OUTPUT) || (tcp && net_nf_any(NULL, NET_NF_INPUT));
}

// Where it comes to from there. `err` is what main_way said, and the answer then is
// NET_MAIN_HOSTS too for one that goes by the host as if there were no rules.
static int main_path(const struct fd *sock, int err, uint8_t protocol, const struct net_vif_way *way, struct net_fwd_path *path) {
    if (err == NET_MAIN_HOSTS && !main_asks(protocol == IPPROTO_TCP))
        return err;
    const bool hosts = err == NET_MAIN_HOSTS;
    struct net_fwd_who who = net_fwd_own(sock->socket.so_mark, hosts ? 0 : way->oif);
    who.by_host = hosts;
    err = net_fwd_walk(path, protocol, &who);
    if (!hosts)
        return err;
    if (err == _ENETUNREACH || err == _EHOSTUNREACH ||
            (err == 0 && !path->translated && (path->kind == NET_FWD_MAIN || path->kind == NET_FWD_OUTSIDE)))
        return NET_MAIN_HOSTS;
    return err;
}

static void name_sock(struct net_main_sock *own, bool v6, const uint8_t *local, uint16_t local_port,
        const uint8_t *peer, uint16_t peer_port) {
    lock(&main_lock, 0);
    own->has_local = own->has_peer = true;
    own->elsewhere = false;
    own->v6 = v6;
    memcpy(own->local, local, 16);
    memcpy(own->peer, peer, 16);
    own->local_port = local_port;
    own->peer_port = peer_port;
    unlock(&main_lock);
}

// A broadcast address of our links': a subnet's, or everybody's (the host's sockets have
// no such address to be bound to).
static bool bound_to_many(const struct fd *sock, bool v6, const uint8_t *addr) {
    static const uint8_t all[4] = {255, 255, 255, 255};
    if (v6)
        return false;
    if (memcmp(addr, all, 4) == 0)
        return sock_is_udp(sock);
    return net_vif_subnet_broadcast(NULL, addr);
}

int net_main_bind(struct fd *sock, const void *addr) {
    if (!net_vif_main() || !sock_is_ours(sock))
        return 1;
    uint8_t bytes[16];
    const bool v6 = net_emul_addr_bytes(addr, bytes);
    if (addr_none(bytes) || addr_loopback(v6, bytes) || (!net_vif_local(NULL, v6, bytes) && !bound_to_many(sock, v6, bytes)))
        return 1;
    if (sock->socket.bind_deferred)
        return _EINVAL;
    struct net_main_sock *own = main_of(sock, true);
    if (own == NULL)
        return _ENOMEM;
    struct sockaddr_storage host;
    uint8_t lo[16];
    uint_t len;
    uint16_t port = 0;
    if (!sock_is_icmp(sock)) {
        loopback_bytes(v6, lo);
        net_emul_write_addr(sock, &host, &len, v6, lo, 0);
        if (bind(sock->real_fd, (struct sockaddr *) &host, len) < 0)
            return errno_map();
        port = host_port(sock, &host);
    }
    lock(&main_lock, 0);
    own->bound = own->has_local = true;
    own->v6 = v6;
    memcpy(own->local, bytes, 16);
    own->local_port = net_main_port(addr) != 0 ? net_main_port(addr) : port;
    unlock(&main_lock);
    main_scope(sock, addr);
    sock->socket.inet_bound = true;
    return 0;
}

bool net_main_bound_addr(struct fd *sock, void *addr) {
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL || !own->bound)
        return false;
    uint_t len;
    net_emul_write_addr(sock, addr, &len, own->v6, own->local, own->local_port);
    return true;
}

bool net_main_ckpt_addr(struct fd *sock, void *addr, uint32_t *len) {
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL || !own->bound || own->has_peer)
        return false;
    struct sockaddr_storage host;
    uint_t host_len;
    net_emul_write_addr(sock, &host, &host_len, own->v6, own->local, own->local_port);
    memcpy(addr, &host, host_len);
    *len = host_len;
    return true;
}

int net_main_connect(struct fd *sock, void *addr, uint_t *addr_len, bool nonblock, int *result) {
    if (!sock_is_ours(sock) || (!main_has() && main_of(sock, false) == NULL))
        return 0;
    const bool tcp = sock->socket.type == SOCK_STREAM_;
    if (tcp && atomic_load(&sock->socket.net_tie) != NULL) {
        int again = net_stack_connect_again(sock, nonblock);
        if (again <= 0) {
            *result = again;
            return 1;
        }
    }
    // (One that is connected, or being connected, or listens: the host says so.)
    if (tcp ? sock->socket.listening || !sock_tcp_unconnected(sock) : !sock_is_udp(sock) && !sock_is_icmp(sock))
        return 0;
    net_main_disconnected(sock);
    if (!main_has())
        return 0;

    uint8_t dst[16], src[16];
    const bool v6 = net_emul_addr_bytes(addr, dst);
    const uint16_t port = net_main_port(addr);
    struct sockaddr_storage host;
    socklen_t len = sizeof(host);
    memset(&host, 0, sizeof(host));
    (void) getsockname(sock->real_fd, (struct sockaddr *) &host, &len);
    uint16_t own_port = 0;
    own_address(sock, v6, &host, src, &own_port);
    struct net_vif_way way = {0};
    main_scope(sock, addr);
    int err = main_way(sock, v6, dst, src, 0, &way);
    if (err == NET_MAIN_HOSTS && (sock_is_icmp(sock) || port == 0 || !main_asks(tcp)))
        return 0;
    *result = err;
    if (err < 0)
        return 1;
    if (err == 0 && !v6 && sock_is_udp(sock) && net_emul_for_many(NULL, false, dst) && !sock_may_broadcast(sock, dst)) {
        *result = _EACCES;
        return 1;
    }
    if (tcp && port == 0) {
        *result = _ECONNREFUSED;
        return 1;
    }
    const int whose = err;
    struct net_main_sock *own = main_of(sock, true);
    *result = _ENOMEM;
    if (own == NULL)
        return 1;

    uint8_t lo[16];
    loopback_bytes(v6, lo);
    if (sock_is_icmp(sock)) {
        name_sock(own, v6, src, 0, dst, port);
        net_emul_write_addr(sock, addr, addr_len, v6, lo, port);
        return 2;
    }
    const uint16_t local_host_port = host_port(sock, &host);
    *result = _EADDRNOTAVAIL;
    if (local_host_port == 0)
        return 1;
    if (own_port == 0)
        own_port = local_host_port;
    struct net_stack_ends ends = {.oif = way.oif, .v6 = v6, .sport = own_port, .dport = port, .ttl = sock_ttl(sock, v6)};
    memcpy(ends.src, src, 16);
    memcpy(ends.dst, dst, 16);
    struct net_fwd_path path = {.from = ends};
    err = main_path(sock, whose, tcp ? IPPROTO_TCP : IPPROTO_UDP, &way, &path);
    if (err == NET_MAIN_HOSTS)
        return 0;
    // (A datagram's is asked about again as it is sent.)
    if (err < 0 && tcp) {
        *result = err;
        return 1;
    }
    if (whose == NET_MAIN_HOSTS && err == 0) {
        memcpy(src, path.from.src, 16);
        memcpy(ends.src, src, 16);
    }

    if (!tcp) {
        // To the door that what comes from there comes by, for the host to let
        // nothing else in.
        uint16_t door_port = 0;
        uint32_t door = 0;
        if (port != 0) {
            err = net_stack_door(&ends, &door, &door_port);
            *result = err;
            if (err < 0)
                return 1;
        }
        name_sock(own, v6, src, own_port, dst, port);
        lock(&main_lock, 0);
        own->door = door;
        unlock(&main_lock);
        net_emul_write_addr(sock, addr, addr_len, v6, lo, door_port);
        return 2;
    }

    if (path.kind == NET_FWD_OUTSIDE || (path.kind == NET_FWD_MAIN && whose == NET_MAIN_HOSTS)) {
        // Sent elsewhere by a rule, where the host brings it.
        const struct net_stack_ends *there = &path.ends;
        uint16_t to_port = there->dport;
        struct sockaddr_storage to;
        uint_t to_len;
        if (path.kind == NET_FWD_MAIN && net_main_listener(v6, there->dst, there->dport, &to, &to_len))
            to_port = net_main_port(&to);
        net_emul_write_addr(sock, addr, addr_len, v6, there->dst, to_port);
        *result = sock_net_host_gate(addr);
        if (*result < 0)
            return 1;
        name_sock(own, v6, src, own_port, dst, port);
        return 2;
    }
    if (path.kind == NET_FWD_MAIN) {
        // To somebody here, whose accept() asks who this is.
        struct sockaddr_storage to;
        uint_t to_len;
        *result = _ECONNREFUSED;
        if (!net_main_listener(v6, path.ends.dst, path.ends.dport, &to, &to_len))
            return 1;
        struct net_main_ends names_there = {.tcp = true, .v6 = v6, .far_port = own_port, .local_port = path.ends.dport};
        memcpy(names_there.far, path.ends.src, 16);
        memcpy(names_there.local, path.ends.dst, 16);
        *result = _ENOMEM;
        if (!net_main_name(local_host_port, &names_there))
            return 1;
        own->announced = local_host_port;
        own->announced_v6 = v6;
        name_sock(own, v6, src, own_port, dst, port);
        net_emul_write_addr(sock, addr, addr_len, v6, lo, net_main_port(&to));
        return 2;
    }
    socket_force_host_nonblock(sock);
    name_sock(own, v6, src, own_port, dst, port);
    *result = net_stack_connect_path(sock, &path, nonblock);
    return 1;
}

bool net_main_accepting(const struct fd *listener, void *addr, uint_t *addr_len,
        struct net_main_ends *ends, uint16_t *host_port) {
    if (!sock_is_ours(listener) || !name_of(true, addr, ends, true))
        return false;
    *host_port = net_main_port(addr);
    net_emul_write_addr(listener, addr, addr_len, ends->v6, ends->far, ends->far_port);
    inet_write_scope(addr, ends->index);
    return true;
}

// Who sent it, to which address and port of ours, and by which interface. False for what
// comes by a tun or from a private network, which was asked about on its way.
static bool host_came(struct fd *sock, bool tcp, int host, const void *from, struct net_stack_ends *came) {
    struct net_main_ends named;
    const struct sockaddr *sa = from;
    if ((sa->sa_family != AF_INET && sa->sa_family != AF_INET6) || name_of(tcp, from, &named, false))
        return false;
    memset(came, 0, sizeof(*came));
    came->v6 = net_emul_addr_bytes(from, came->src);
    came->sport = net_main_port(from);
    struct sockaddr_storage here;
    socklen_t len = sizeof(here);
    memset(&here, 0, sizeof(here));
    (void) getsockname(host, (struct sockaddr *) &here, &len);
    uint8_t own[16];
    came->dport = net_main_port(&here);
    own_address(sock, came->v6, &here, own, &came->dport);
    struct host_reach reach = {0};
    const bool lo = addr_loopback(came->v6, came->src), reached = !lo && host_reaches(came->v6, came->src, &reach);
    came->oif = lo || (reached && reach.own) ? NET_NS_LO_INDEX : (int) reach.ifindex;
    if (net_emul_addr_bytes(&here, came->dst) != came->v6 || addr_none(came->dst))
        memcpy(came->dst, came->oif == NET_NS_LO_INDEX ? came->src : reach.src, 16);
    return true;
}

bool net_main_refuses(struct fd *listener, int host, const void *from) {
    struct net_stack_ends came;
    return net_nf_any(NULL, NET_NF_HOOKS) && sock_is_ours(listener) && host_came(listener, true, host, from, &came) &&
        net_fwd_arrives(&came, IPPROTO_TCP, 0) < 0;
}

bool net_main_asks(const struct fd *sock) {
    return (net_nf_any(NULL, NET_NF_INPUT) || net_nf_any(NULL, NET_NF_PREROUTING)) && sock_is_ours(sock) && sock_is_udp(sock);
}

static uint32_t sock_hears(struct fd *sock) {
    static _Atomic uint32_t last;
    uint32_t hears = atomic_load(&sock->socket.net_hears);
    if (hears != 0)
        return hears;
    while ((hears = atomic_fetch_add(&last, 1) + 1) == 0)
        ;
    uint32_t none = 0;
    return atomic_compare_exchange_strong(&sock->socket.net_hears, &none, hears) ? hears : none;
}

// Who sent it and to where, as the program knows them: for a filter.
static void dgram_ends(struct fd *sock, const struct sockaddr_storage *host, uint_t from_len, struct net_stack_ends *came) {
    struct sockaddr_storage from = *host, here;
    socklen_t host_len = sizeof(here);
    uint_t len = from_len;
    uint8_t local[16];
    bool v6;
    struct net_main_ends named;
    if (!sock->socket.net_emul && host_came(sock, false, sock->real_fd, host, came))
        return;
    memset(came, 0, sizeof(*came));
    came->oif = NET_NS_LO_INDEX;
    if (!sock->socket.net_emul) {
        if (!name_of(false, host, &named, false))
            return;
        came->v6 = named.v6;
        came->oif = named.index;
        came->sport = named.far_port;
        came->dport = named.local_port;
        memcpy(came->src, named.far, 16);
        memcpy(came->dst, named.local, 16);
        return;
    }
    memset(&here, 0, sizeof(here));
    (void) getsockname(sock->real_fd, (struct sockaddr *) &here, &host_len);
    uint_t here_len = (uint_t) host_len;
    net_emul_from_host(sock, &here, &here_len);
    came->dport = net_main_port(&here);
    int32_t ttl;
    const bool known = net_emul_dgram_to(sock, host, from_len, &v6, came->dst, local, &came->oif, &ttl);
    net_emul_from_host(sock, &from, &len);
    came->v6 = net_emul_addr_bytes(&from, came->src);
    came->sport = net_main_port(&from);
    if (!known)
        memcpy(came->dst, came->src, 16);
}

int net_main_heard(struct fd *sock) {
    while (true) {
        struct sockaddr_storage from;
        char byte;
        struct iovec iov = {.iov_base = &byte, .iov_len = 1};
        struct msghdr one = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1};
        memset(&from, 0, sizeof(from));
        const ssize_t n = recvmsg(sock->real_fd, &one, MSG_PEEK | MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return errno == EAGAIN ? 0 : -1;
        struct net_stack_ends came;
        const bool refused = net_main_asks(sock) && host_came(sock, false, sock->real_fd, &from, &came) &&
            net_fwd_arrives(&came, IPPROTO_UDP, sock_hears(sock)) != 0;
        if (!refused) {
            if (sock_is_filtered(sock))
                dgram_ends(sock, &from, one.msg_namelen, &came);
            if (dgram_filter_takes(sock, &came))
                return 1;
        }
        (void) recv(sock->real_fd, &byte, 1, MSG_DONTWAIT);
    }
}

void net_main_said(struct fd *sock, const struct msghdr *msg) {
    if (!net_main_asks(sock))
        return;
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    const void *to = msg->msg_name;
    if (to == NULL) {
        if (getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) < 0)
            return;
        to = &peer;
    }
    uint8_t dst[16];
    const bool v6 = net_emul_addr_bytes(to, dst);
    if (addr_none(dst))
        loopback_bytes(v6, dst);
    net_fwd_said(sock_hears(sock), v6, dst, net_main_port(to));
}

void net_main_accepted(struct fd *sock, const struct net_main_ends *ends, uint16_t host_port) {
    struct net_main_sock *own = main_of(sock, true);
    if (own != NULL)
        name_sock(own, ends->v6, ends->local, ends->local_port, ends->far, ends->far_port);
    struct net_vif_info info;
    if (ends->v6 && net_is_link_scope(ends->far) && net_vif_get(NULL, ends->index, NULL, &info) == 0)
        snprintf(sock->socket.so_bindtodevice, sizeof(sock->socket.so_bindtodevice), "%s", info.name);
    net_stack_accepted_host(sock, ends->v6, host_port);
}

void net_main_local_name(const struct fd *sock, void *addr) {
    struct net_main_sock *own = main_of((struct fd *) sock, false);
    if (own == NULL)
        return;
    uint_t len;
    // (A connection that was not made leaves it the port alone.)
    if (!own->bound && own->has_local && net_stack_no_connection(sock))
        return;
    lock(&main_lock, 0);
    if (own->has_local)
        net_emul_write_addr(sock, addr, &len, own->v6, own->local,
                sock_is_icmp(sock) ? net_main_port(addr) : own->local_port);
    unlock(&main_lock);
}

void net_main_peer_name(const struct fd *sock, void *addr) {
    struct net_main_sock *own = main_of((struct fd *) sock, false);
    if (own == NULL)
        return;
    uint_t len;
    lock(&main_lock, 0);
    if (own->has_peer)
        net_emul_write_addr(sock, addr, &len, own->v6, own->peer, own->peer_port);
    unlock(&main_lock);
}

// ---- who can be reached --------------------------------------------------------

// How well a packet for `dst` suits this one, or -1 for not at all: one bound there
// suits it better than one that takes any address, and one connected to where it is from
// better than one that is not.
static int reach_score(const struct net_main_sock *own, bool tcp, bool v6, const uint8_t *dst, uint16_t port,
        const uint8_t *from, uint16_t from_port, const char *link) {
    if (own->port != port || (own->sock->socket.type == SOCK_STREAM_) != tcp || own->elsewhere)
        return -1;
    // (One bound to a link hears that one alone, and is asked before one that is not.)
    const char *device = own->sock->socket.so_bindtodevice;
    if (link != NULL && device[0] != '\0' && strcmp(device, link) != 0)
        return -1;
    int score = device[0] != '\0' ? 4 : 0;
    if (own->has_local) {
        if (own->v6 != v6 || !addr_is(v6, own->local, dst))
            return -1;
        score += 1;
    } else if (!own->wildcard || (own->sock->socket.domain == AF_INET6_ ? !v6 && own->v6only : v6)) {
        return -1;
    }
    if (own->has_peer) {
        if (from == NULL || own->peer_port != from_port || !addr_is(v6, own->peer, from))
            return -1;
        score += 2;
    }
    return score;
}

// The one a packet for `dst` is for.
static struct net_main_sock *reach_locked(bool tcp, bool v6, const uint8_t *dst, uint16_t port,
        const uint8_t *from, uint16_t from_port, const char *link) {
    struct net_main_sock *own, *best = NULL;
    int best_score = -1;
    list_for_each_entry(&reachable, own, links) {
        const int score = reach_score(own, tcp, v6, dst, port, from, from_port, link);
        if (score > best_score) {
            best = own;
            best_score = score;
        }
    }
    return best;
}

static void host_name_locked(const struct net_main_sock *own, bool v6, struct sockaddr_storage *to, uint_t *len) {
    net_main_loopback(v6, own->host_port, to, len);
    if (own->host_addr_set && own->host_addr_v6 == v6)
        inet_write_addr(v6 ? AF_INET6_ : AF_INET_, to, len, v6, own->host_addr, own->host_port);
}

int net_main_dgram_hearers(bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, uint16_t from_port, int iif,
        struct net_hearer **hearers) {
    struct net_vif_info info;
    if (iif == 0 || net_vif_get(NULL, iif, NULL, &info) < 0)
        info.name[0] = '\0';
    struct net_main_sock *own;
    int count = 0, room = 0;
    *hearers = NULL;
    lock(&main_lock, 0);
    list_for_each_entry(&reachable, own, links) {
        if (reach_score(own, false, v6, dst, port, from, from_port, info.name) < 0 ||
                (net_is_group(v6, dst) && !sock_mcast_takes(own->sock, v6, iif, dst, from)))
            continue;
        if (count == room) {
            struct net_hearer *more = realloc(*hearers, (size_t) (room = room * 2 + 4) * sizeof(*more));
            if (more == NULL)
                break;
            *hearers = more;
        }
        struct net_hearer *one = &(*hearers)[count];
        memset(one, 0, sizeof(*one));
        host_name_locked(own, v6, &one->at, &one->len);
        // (Those that share a port of the host's are one to it.)
        bool known = false;
        for (int i = 0; i < count && !known; i++)
            known = (*hearers)[i].len == one->len && memcmp(&(*hearers)[i].at, &one->at, one->len) == 0;
        count += !known;
    }
    unlock(&main_lock);
    if (count == 0) {
        free(*hearers);
        *hearers = NULL;
    }
    return count;
}

static bool reach(bool tcp, bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, uint16_t from_port, int iif,
        struct sockaddr_storage *to, uint_t *len) {
    char device[sizeof(((struct fd *) NULL)->socket.so_bindtodevice)] = "";
    struct net_vif_info info;
    const bool known = iif != 0 && net_vif_get(NULL, iif, NULL, &info) == 0;
    lock(&main_lock, 0);
    struct net_main_sock *own = reach_locked(tcp, v6, dst, port, from, from_port, known ? info.name : NULL);
    if (own != NULL) {
        host_name_locked(own, v6, to, len);
        memcpy(device, own->sock->socket.so_bindtodevice, sizeof(device));
    }
    unlock(&main_lock);
    // (One bound to an interface of the host's hears that one only.)
    return own != NULL && (device[0] == '\0' || net_vif_get(NULL, 0, device, &info) == 0);
}

bool net_main_listener(bool v6, const uint8_t *dst, uint16_t port, struct sockaddr_storage *to, uint_t *len) {
    return reach(true, v6, dst, port, NULL, 0, 0, to, len);
}

bool net_main_dgram_binding(bool v6, const uint8_t *dst, uint16_t port, const uint8_t *from, uint16_t from_port, int iif,
        struct sockaddr_storage *to, uint_t *len) {
    return reach(false, v6, dst, port, from, from_port, iif, to, len);
}

void net_main_dgram_error(bool v6, const uint8_t *src, uint16_t sport, const uint8_t *dst, uint16_t dport, const struct net_said *said) {
    lock(&main_lock, 0);
    struct net_main_sock *own = reach_locked(false, v6, src, sport, dst, dport, NULL);
    if (own != NULL)
        sock_told(own->sock, v6, dst, dport, said, own->has_peer);
    unlock(&main_lock);
}

// ---- datagrams -------------------------------------------------------------------

// What a send's control messages say of where it leaves from: false for an
// interface of the host's.
static bool control_source(const struct msghdr *msg, bool v6, uint8_t src[16], int *oif) {
    for (struct cmsghdr *c = msg->msg_controllen != 0 ? CMSG_FIRSTHDR(msg) : NULL; c != NULL; c = CMSG_NXTHDR((struct msghdr *) msg, c)) {
        uint32_t index = 0;
        uint8_t from[16] = {0};
        const uint8_t *data = CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO && c->cmsg_len >= CMSG_LEN(12)) {
            memcpy(&index, data, 4);
            memcpy(from, data + 4, 4);
        } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == HOST_IPV6_PKTINFO && c->cmsg_len >= CMSG_LEN(20)) {
            memcpy(&index, data + 16, 4);
            if (v6)
                memcpy(from, data, 16);
            else
                memcpy(from, data + 12, 4);
        } else {
            continue;
        }
        if (!addr_none(from))
            memcpy(src, from, 16);
        struct net_vif_info info;
        if (index != 0 && net_vif_get(NULL, (int) index, NULL, &info) < 0)
            return false;
        *oif = (int) index;
    }
    return true;
}

int net_main_send(struct fd *sock, const struct msghdr *msg) {
    int scope = 0;
    if (!main_has() || !sock_is_ours(sock) || !sock_is_udp(sock))
        return NET_MAIN_HOSTS;
    struct net_main_sock *own = main_of(sock, false);
    const bool connected = own != NULL && own->has_peer;
    uint8_t dst[16], src[16];
    uint16_t port;
    bool v6;
    if (msg->msg_name != NULL) {
        const struct sockaddr *sa = msg->msg_name;
        if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
            return NET_MAIN_HOSTS;
        v6 = net_emul_addr_bytes(sa, dst);
        port = net_main_port(sa);
        scope = net_emul_scope(sa);
    } else if (connected) {
        v6 = own->v6;
        memcpy(dst, own->peer, 16);
        port = own->peer_port;
    } else {
        // (On the host: it has a port by now, that can be written to.)
        return NET_MAIN_HOSTS;
    }
    struct sockaddr_storage host;
    memset(&host, 0, sizeof(host));
    uint16_t own_port = 0;
    memset(src, 0, 16);
    if (connected && own->v6 == v6) {
        memcpy(src, own->local, 16);
        own_port = own->local_port;
    } else {
        socklen_t len = sizeof(host);
        (void) getsockname(sock->real_fd, (struct sockaddr *) &host, &len);
        own_address(sock, v6, &host, src, &own_port);
    }
    int oif = scope != 0 && net_vif_get(NULL, scope, NULL, NULL) == 0 ? scope : 0;
    if (!control_source(msg, v6, src, &oif))
        return NET_MAIN_HOSTS;
    struct net_vif_way way = {0};
    int err = main_way(sock, v6, dst, src, oif, &way);
    const int whose = err;
    const int hosts = connected && msg->msg_name == NULL ? _ENETUNREACH : NET_MAIN_HOSTS;
    if (err == NET_MAIN_HOSTS && (port == 0 || !net_nf_any(NULL, NET_NF_OUTPUT)))
        return hosts;
    if (err < 0)
        return err;
    // What became of an earlier one is said first.
    err = sock_take_pending_error(sock);
    if (err < 0)
        return err;
    if (port == 0)
        return _EINVAL;
    if (own == NULL || list_empty(&own->links)) {
        if (host_port(sock, &host) == 0)
            return _EAGAIN;
        net_main_open(sock);
    }
    if (own_port == 0)
        own_port = host_port(sock, &host);
    struct net_fwd_path path = {.from = {.oif = way.oif, .v6 = v6, .sport = own_port, .dport = port, .ttl = sock_ttl(sock, v6)}};
    memcpy(path.from.src, src, 16);
    memcpy(path.from.dst, dst, 16);
    const struct net_fwd_who who = net_fwd_own(sock->socket.so_mark, way.oif);
    if (whose == 0 && way.oif != 0 && !v6 && net_emul_for_many(NULL, false, dst) && !sock_may_broadcast(sock, dst))
        return _EACCES;
    const bool group = net_is_group(v6, dst);
    if (group)
        path.from.ttl = sock_mcast_ttl(sock, v6);
    const int many = whose != 0 ? 0 : net_fwd_many(&path, &who);
    if (many < 0)
        return many;
    if (many == 1 && group) {
        path.no_loop = !sock_mcast_loops(sock, v6);
        path.stays = path.from.ttl == 0;
    }
    if (many == 0 && !net_stack_udp_known(&path))
        err = main_path(sock, whose, IPPROTO_UDP, &way, &path);
    if (err == NET_MAIN_HOSTS)
        return hosts;

    size_t len = sock_iov_requested(msg->msg_iov, (size_t) msg->msg_iovlen);
    uint8_t *whole = NULL;
    const void *data = msg->msg_iovlen == 1 ? msg->msg_iov[0].iov_base : NULL;
    if (msg->msg_iovlen != 1) {
        data = whole = malloc(len != 0 ? len : 1);
        if (whole == NULL)
            return _ENOMEM;
        size_t at = 0;
        for (size_t i = 0; i < (size_t) msg->msg_iovlen; at += msg->msg_iov[i++].iov_len)
            memcpy(whole + at, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
    }
    // (Nobody there: that is for the next call to say, and only of a peer.)
    if (err == 0 && path.kind == NET_FWD_MAIN && !path.translated)
        err = net_stack_udp_here(&path.from, data, len);
    else if (err == 0)
        err = net_stack_udp_path(&path, data, len);
    // (Here the one who has nobody with the port is who it was sent to.)
    if (err == _ECONNREFUSED && !path.told) {
        path.told = true;
        memcpy(path.teller, dst, 16);
    }
    struct net_said said;
    if (net_lost_said(&path, data, len, &said))
        net_main_dgram_error(v6, path.from.src, own_port, dst, port, &said);
    if (err == _ECONNREFUSED || err == _EHOSTUNREACH || err == _ETIMEDOUT)
        err = 0;
    free(whole);
    return err < 0 ? err : (int) len;
}

void net_main_from(const struct fd *sock, void *addr) {
    struct net_main_ends ends;
    uint_t len;
    if (sock_is_ours(sock) && sock_is_udp(sock) && name_of(false, addr, &ends, false)) {
        net_emul_write_addr(sock, addr, &len, ends.v6, ends.far, ends.far_port);
        inet_write_scope(addr, ends.index);
    }
}

void net_main_control(const struct fd *sock, const void *from, struct msghdr *msg) {
    struct net_main_ends ends;
    if (from == NULL || msg->msg_controllen == 0 || atomic_load(&n_names) == 0 || !sock_is_ours(sock) ||
            !sock_is_udp(sock) || !name_of(false, from, &ends, false))
        return;
    const uint32_t index = (uint32_t) ends.index;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c != NULL; c = CMSG_NXTHDR(msg, c)) {
        uint8_t *data = CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO && c->cmsg_len >= CMSG_LEN(12) && !ends.v6) {
            // (The address to answer from, and the one it was sent to.)
            uint8_t local[16];
            memcpy(local, ends.local, 16);
            if (net_emul_for_many(NULL, false, ends.local))
                net_vif_source(NULL, ends.index, false, ends.far, local);
            memcpy(data, &index, 4);
            memcpy(data + 4, local, 4);
            memcpy(data + 8, ends.local, 4);
        } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == HOST_IPV6_PKTINFO && c->cmsg_len >= CMSG_LEN(20)) {
            if (ends.v6)
                memcpy(data, ends.local, 16);
            else
                memcpy(data + 12, ends.local, 4);
            memcpy(data + 16, &index, 4);
        } else if (ends.ttl != 0 && c->cmsg_level == IPPROTO_IP && (c->cmsg_type == IP_TTL || c->cmsg_type == IP_RECVTTL) && c->cmsg_len >= CMSG_LEN(1)) {
            const int ttl = ends.ttl;
            if (c->cmsg_len >= CMSG_LEN(sizeof(ttl)))
                memcpy(data, &ttl, sizeof(ttl));
            else
                *data = ends.ttl;
        }
    }
}

void net_main_beside(const struct fd *sock, struct sockaddr_storage *own_addr) {
    struct net_main_sock *own = main_of((struct fd *) sock, false);
    if (own == NULL || !own->has_peer || own->bound)
        return;
    static const uint8_t none[16];
    uint_t len;
    net_emul_write_addr(sock, own_addr, &len, sock->socket.domain == AF_INET6_, none, net_main_port(own_addr));
}

// ---- ICMP ---------------------------------------------------------------------------
//
// An ICMP socket of the host's hears what the host hears. So when a reply comes by
// a tun to a request that such a socket sent there, the same request is sent from
// it to the host's loopback, and it is the host's reply that is received. Who it
// was from is looked up by its id and sequence number.

static void iov_copy(const struct iovec *iov, size_t count, size_t skip, uint8_t *bytes, size_t len, bool into) {
    for (size_t i = 0; i < count && len > 0; i++) {
        if (skip >= iov[i].iov_len) {
            skip -= iov[i].iov_len;
            continue;
        }
        size_t n = iov[i].iov_len - skip < len ? iov[i].iov_len - skip : len;
        uint8_t *at = (uint8_t *) iov[i].iov_base + skip;
        if (into)
            memcpy(at, bytes, n);
        else
            memcpy(bytes, at, n);
        bytes += n;
        len -= n;
        skip = 0;
    }
}

int net_main_send_icmp(struct fd *sock, const struct iovec *iov, size_t count, const void *dest) {
    if (!net_vif_main() || !sock_is_ours(sock) || !sock_is_icmp(sock))
        return NET_MAIN_HOSTS;
    struct net_main_sock *own = main_of(sock, false);
    const bool connected = own != NULL && own->has_peer;
    if (dest == NULL && !connected)
        return NET_MAIN_HOSTS;
    uint8_t dst[16], src[16];
    bool v6 = sock->socket.domain == AF_INET6_;
    memset(src, 0, 16);
    if (own != NULL && own->has_local && own->v6 == v6)
        memcpy(src, own->local, 16);
    if (dest == NULL)
        memcpy(dst, own->peer, 16);
    else if (net_emul_addr_bytes(dest, dst) != v6)
        return NET_MAIN_HOSTS;
    struct net_vif_way way;
    int err = main_way(sock, v6, dst, src, 0, &way);
    if (err == NET_MAIN_HOSTS || err < 0)
        return err;
    struct net_fwd_path path = {.from = {.oif = way.oif, .v6 = v6, .ttl = sock_ttl(sock, v6)}};
    memcpy(path.from.src, src, 16);
    memcpy(path.from.dst, dst, 16);
    err = main_path(sock, 0, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, &way, &path);
    if (err == _EPERM)
        return err;
    const bool nobody = err < 0;
    const size_t len = sock_iov_requested(iov, count);
    if (len < 8)
        return _EINVAL;
    if (len > 65507)
        return _EMSGSIZE;
    err = sock_take_pending_error(sock);
    if (err < 0)
        return err;
    own = main_of(sock, true);
    uint8_t *msg = malloc(len);
    struct ping *pings = own != NULL && own->pings == NULL ? calloc(PINGS_MAX, sizeof(*pings)) : NULL;
    if (own == NULL || msg == NULL || (own->pings == NULL && pings == NULL)) {
        free(msg);
        free(pings);
        return _ENOMEM;
    }
    iov_copy(iov, count, 0, msg, len, false);
    if (v6)
        net_emul_icmp_set_checksum(msg, len, true, src, dst);
    lock(&main_lock, 0);
    if (own->pings == NULL) {
        own->pings = pings;
        pings = NULL;
        list_remove(&own->links);
        list_add(&pingers, &own->links);
    }
    struct ping *ping = &own->pings[own->next_ping++ % PINGS_MAX];
    *ping = (struct ping) {.used = true, .v6 = v6};
    memcpy(&ping->id, msg + 4, 2);
    memcpy(&ping->seq, msg + 6, 2);
    memcpy(ping->far, dst, 16);
    memcpy(ping->local, src, 16);
    unlock(&main_lock);
    free(pings);
    if (nobody) {
        err = 0;
    } else if (path.kind == NET_FWD_MAIN || path.kind == NET_FWD_NS) {
        // Its answer, which comes at once.
        const uint8_t protocol = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, asked = msg[0];
        if (net_packet_any() && asked == (v6 ? 128 : 8)) {
            net_packet_passes(NULL, v6, protocol, src, dst, 0, 64, msg, len);
            msg[0] = v6 ? 129 : 0;
            net_emul_icmp_set_checksum(msg, len, v6, dst, src);
            net_packet_passes(path.ends.ns, v6, protocol, dst, src, 0, 64, msg, len);
            msg[0] = asked;
            net_emul_icmp_set_checksum(msg, len, v6, src, dst);
        }
        net_main_icmp_arrived(v6, msg, len, dst, src, 64);
    } else {
        net_packet_passes(NULL, v6, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP, src, dst, 0, 64, msg, len);
        err = net_stack_icmp_path(&path, msg, len);
    }
    free(msg);
    return err < 0 ? err : (int) len;
}

void net_main_icmp_arrived(bool v6, const uint8_t *msg, size_t len, const uint8_t *from, const uint8_t *UNUSED(to), uint8_t ttl) {
    // (The request itself, where it was to an address of ours.)
    if (len < 8 || msg[1] != 0 || (msg[0] != (v6 ? 129 : 0) && msg[0] != (v6 ? 128 : 8)))
        return;
    uint16_t id, seq;
    memcpy(&id, msg + 4, 2);
    memcpy(&seq, msg + 6, 2);
    uint8_t *again = NULL;
    lock(&main_lock, 0);
    struct net_main_sock *own;
    list_for_each_entry(&pingers, own, links) {
        struct ping *ping = NULL;
        for (int i = 0; i < PINGS_MAX && ping == NULL; i++) {
            struct ping *p = &own->pings[i];
            if (p->used && !p->arrived && p->v6 == v6 && p->id == id && p->seq == seq && addr_is(v6, p->far, from))
                ping = p;
        }
        if (ping == NULL)
            continue;
        if (again == NULL) {
            if ((again = malloc(len)) == NULL)
                break;
            memcpy(again, msg, len);
            again[0] = v6 ? 128 : 8;
            net_emul_icmp_set_checksum(again, len, false, NULL, NULL);
        }
        ping->arrived = true;
        ping->ttl = ttl;
        struct sockaddr_storage lo;
        uint_t lo_len;
        net_main_loopback(v6, 0, &lo, &lo_len);
        if (own->has_peer)
            (void) !send(own->sock->real_fd, again, len, MSG_DONTWAIT);
        else
            (void) !sendto(own->sock->real_fd, again, len, MSG_DONTWAIT, (struct sockaddr *) &lo, lo_len);
    }
    unlock(&main_lock);
    free(again);
}

bool net_main_icmp_is_own(struct fd *sock, const uint8_t *msg) {
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL || own->pings == NULL)
        return false;
    if (msg == NULL)
        return true;
    bool its = false;
    lock(&main_lock, 0);
    for (int i = 0; i < PINGS_MAX && !its; i++) {
        const struct ping *p = &own->pings[i];
        its = p->used && p->arrived && memcmp(&p->id, msg + 4, 2) == 0 && memcmp(&p->seq, msg + 6, 2) == 0;
    }
    unlock(&main_lock);
    return its;
}

void net_main_icmp_error(bool v6, uint16_t id, const uint8_t *dst, const struct net_said *said) {
    lock(&main_lock, 0);
    struct net_main_sock *own;
    list_for_each_entry(&pingers, own, links) {
        bool its = false;
        for (int i = 0; i < PINGS_MAX; i++)
            its |= own->pings[i].used && own->pings[i].v6 == v6 && own->pings[i].id == id && addr_is(v6, own->pings[i].far, dst);
        if (its)
            sock_told(own->sock, v6, dst, 0, said, own->has_peer);
    }
    unlock(&main_lock);
}

// The time to live in the host's control messages, which is its own answer's.
static void control_ttl(struct msghdr *msg, uint8_t ttl) {
    for (struct cmsghdr *c = msg->msg_controllen != 0 ? CMSG_FIRSTHDR(msg) : NULL; c != NULL; c = CMSG_NXTHDR(msg, c)) {
        const size_t len = c->cmsg_len - CMSG_LEN(0);
        const int32_t wide = ttl;
        if ((c->cmsg_level != IPPROTO_IP || (c->cmsg_type != IP_TTL && c->cmsg_type != IP_RECVTTL)) &&
                (c->cmsg_level != IPPROTO_IPV6 || c->cmsg_type != HOST_IPV6_HOPLIMIT))
            continue;
        if (len == 1)
            *(uint8_t *) CMSG_DATA(c) = ttl;
        else if (len >= sizeof(wide))
            memcpy(CMSG_DATA(c), &wide, sizeof(wide));
    }
}

void net_main_icmp_from(struct fd *sock, struct msghdr *msg, size_t len, bool peek) {
    const struct iovec *iov = msg->msg_iov;
    const size_t count = (size_t) msg->msg_iovlen;
    struct net_main_sock *own = main_of(sock, false);
    if (own == NULL || own->pings == NULL)
        return;
    const bool v6 = sock->socket.domain == AF_INET6_;
    uint8_t ip[20] = {0}, head[8] = {0};
    // A raw IPv4 socket is given the IP header as well.
    size_t header = 0;
    if (!v6 && sock->socket.type != SOCK_DGRAM_ && len >= sizeof(ip)) {
        iov_copy(iov, count, 0, ip, sizeof(ip), false);
        header = (size_t) (ip[0] & 15) * 4;
    }
    if (len < header + sizeof(head) || sock_iov_requested(iov, count) < header + sizeof(head))
        return;
    iov_copy(iov, count, header, head, sizeof(head), false);
    if (head[0] != (v6 ? 129 : 0))
        return;
    lock(&main_lock, 0);
    for (int i = 0; i < PINGS_MAX; i++) {
        struct ping *ping = &own->pings[i];
        if (!ping->used || !ping->arrived || memcmp(&ping->id, head + 4, 2) != 0 || memcmp(&ping->seq, head + 6, 2) != 0)
            continue;
        uint_t addr_len;
        if (msg->msg_name != NULL)
            net_emul_write_addr(sock, msg->msg_name, &addr_len, v6, ping->far, 0);
        control_ttl(msg, ping->ttl);
        if (header != 0) {
            ip[8] = ping->ttl;
            memcpy(ip + 12, ping->far, 4);
            memcpy(ip + 16, ping->local, 4);
            iov_copy(iov, count, 0, ip, sizeof(ip), true);
        }
        ping->used = peek;
        break;
    }
    unlock(&main_lock);
}
