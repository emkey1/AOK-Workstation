#include "fs/sock/sock_internal.h"

// ---------------------------------------------------------------------
// Guest-loopback NAT.
//
// iSH's guest has no network namespace of its own -- every guest socket
// is a host socket. That breaks two things a Linux userland takes for
// granted about loopback: any 127.x.y.z address works (macOS only has
// 127.0.0.1 unless root adds aliases), and root can bind ports < 1024
// (iSH never runs as root on macOS or iOS). systemd-resolved's DNS stub
// listener needs BOTH (127.0.0.53:53) and treats bind failure as fatal.
//
// When a guest AF_INET bind fails with EADDRNOTAVAIL/EACCES/EPERM on a
// loopback (or wildcard-with-privileged-port) endpoint, the host socket
// is re-bound to 127.0.0.1 with an ephemeral port and the guest-visible
// endpoint is recorded in a process-wide table. Guest-to-guest loopback
// traffic is then translated at the edges: connect/sendto/sendmsg
// destinations matching a recorded guest endpoint are rewritten to the
// real host endpoint, and recvfrom/recvmsg source addresses (plus
// getsockname/getpeername) are rewritten back, so e.g. glibc's stub
// resolver -- which checks that a DNS reply's source address is exactly
// the 127.0.0.53:53 it queried -- sees what it expects. Traffic from
// outside the emulator can't reach these endpoints either way, so the
// translation only ever has to be guest-consistent, not host-visible.
// ---------------------------------------------------------------------

struct inet_nat_entry {
    struct list list;
    uint32_t guest_addr;   // network byte order; INADDR_ANY = wildcard
    uint16_t guest_port;   // network byte order
    uint16_t host_port;    // network byte order
    int type;              // SOCK_STREAM_ / SOCK_DGRAM_
    bool reuseport;        // owner had SO_REUSEPORT set at bind time
    struct fd *owner;
};

static lock_t inet_nat_lock = LOCK_INITIALIZER;
static struct list inet_nat_table = LIST_INITIALIZER(inet_nat_table);

static bool inet_addr_is_loopback(uint32_t addr_be) {
    return (ntohl(addr_be) >> 24) == 127;
}

// Does this guest endpoint collide with one already NAT'd? The host cannot
// answer that for us: every NAT'd bind lands on 127.0.0.1:<ephemeral>, a
// different port each time, so two guests asking for the SAME 127.x alias and
// port both succeed at the host and each believes it owns the endpoint --
// while only one of them can ever be reached. Linux says EADDRINUSE.
//
// Same overlap rule as an ordinary bind: identical address and port collide,
// and a wildcard collides with any specific address on that port. Port 0 is
// an ephemeral request and never collides. Two sockets that both asked for
// SO_REUSEPORT may share, as they may on Linux.
//
// Caller must NOT hold inet_nat_lock.
static bool inet_nat_endpoint_taken(uint32_t guest_addr, uint16_t guest_port,
        int type, bool reuseport) {
    if (guest_port == 0)
        return false;
    bool taken = false;
    lock(&inet_nat_lock, 0);
    struct inet_nat_entry *entry;
    list_for_each_entry(&inet_nat_table, entry, list) {
        if (entry->guest_port != guest_port || entry->type != type)
            continue;
        bool same_addr = entry->guest_addr == guest_addr;
        bool wildcard = entry->guest_addr == htonl(INADDR_ANY) ||
                        guest_addr == htonl(INADDR_ANY);
        if (!same_addr && !wildcard)
            continue;
        if (reuseport && entry->reuseport)
            continue;
        taken = true;
        break;
    }
    unlock(&inet_nat_lock);
    return taken;
}

// Try to recover a failed AF_INET bind by re-binding to
// 127.0.0.1:<ephemeral> and recording the guest-visible endpoint.
// Returns 0 on success, negative errno to report the original failure.
int inet_nat_bind_fallback(struct fd *sock, struct sockaddr_in *sin, int orig_err) {
    if (sin->sin_family != AF_INET)
        return orig_err;
    bool loopback = inet_addr_is_loopback(sin->sin_addr.s_addr);
    bool wildcard = sin->sin_addr.s_addr == htonl(INADDR_ANY);
    bool priv_port = sin->sin_port != 0 && ntohs(sin->sin_port) < 1024;
    if (!(loopback || (wildcard && priv_port)))
        return orig_err;

    uint32_t guest_addr = sin->sin_addr.s_addr;
    uint16_t guest_port = sin->sin_port;

    // Checked before the host bind, so a rejected duplicate leaves the socket
    // exactly as it was rather than bound to a stray ephemeral port.
    bool reuseport = sock->socket.reuseport;
    if (inet_nat_endpoint_taken(guest_addr, guest_port, sock->socket.type, reuseport))
        return _EADDRINUSE;

    struct sockaddr_in host_sin = *sin;
    if (loopback)
        host_sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    host_sin.sin_port = 0;
    if (bind(sock->real_fd, (struct sockaddr *) &host_sin, sizeof(host_sin)) < 0)
        return orig_err;
    socklen_t host_len = sizeof(host_sin);
    if (getsockname(sock->real_fd, (struct sockaddr *) &host_sin, &host_len) < 0)
        return orig_err;

    struct inet_nat_entry *entry = malloc(sizeof(*entry));
    if (entry == NULL)
        return _ENOMEM;
    entry->guest_addr = guest_addr;
    entry->guest_port = guest_port;
    entry->host_port = host_sin.sin_port;
    entry->type = sock->socket.type;
    entry->reuseport = reuseport;
    entry->owner = sock;
    lock(&inet_nat_lock, 0);
    list_add_tail(&inet_nat_table, &entry->list);
    unlock(&inet_nat_lock);

    sock->socket.inet_nat_bound = true;
    sock->socket.inet_nat_bound_addr = guest_addr;
    sock->socket.inet_nat_bound_port = guest_port;
    STRACE(" [nat: guest %#x:%u -> host 127.0.0.1:%u]",
            ntohl(guest_addr), ntohs(guest_port), ntohs(host_sin.sin_port));
    // The loopback-alias case (127.x.y.z -> 127.0.0.1) is a transparent,
    // harmless substitution -- same reachability either way. A wildcard
    // bind on a privileged port is not: the guest asked to be reachable
    // from the whole network (e.g. sshd on :22) and, because iSH never
    // runs as root, silently got a loopback-only listener instead, with
    // no error to notice. Surfacing that distinction is the whole point
    // of this warning; ports >=1024 don't hit this path at all, since a
    // non-root process can really bind those on a wildcard address.
    if (wildcard && priv_port) {
        printk("WARNING: %d(%s) bound 0.0.0.0:%u but AOK-Workstation can't bind privileged "
               "ports as non-root -- this socket is loopback-only, NOT reachable "
               "from the network. Use a port >=1024 for anything meant to accept "
               "external connections.\n",
               current->pid, current->comm, ntohs(guest_port));
    }
    return 0;
}

// Rewrites a destination the guest addressed at a NAT'd guest endpoint to
// the real host endpoint. Returns true if rewritten.
bool inet_nat_rewrite_dest(struct fd *sock, void *sockaddr) {
    struct sockaddr_in *sin = sockaddr;
    if (sin->sin_family != AF_INET || !inet_addr_is_loopback(sin->sin_addr.s_addr))
        return false;
    bool rewritten = false;
    lock(&inet_nat_lock, 0);
    struct inet_nat_entry *entry;
    // Exact-address entries take priority over wildcard (INADDR_ANY) ones.
    struct inet_nat_entry *wildcard_match = NULL;
    list_for_each_entry(&inet_nat_table, entry, list) {
        if (entry->type != sock->socket.type || entry->guest_port != sin->sin_port)
            continue;
        if (entry->guest_addr == sin->sin_addr.s_addr) {
            sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin->sin_port = entry->host_port;
            rewritten = true;
            break;
        }
        if (entry->guest_addr == htonl(INADDR_ANY) && wildcard_match == NULL)
            wildcard_match = entry;
    }
    if (!rewritten && wildcard_match != NULL) {
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin->sin_port = wildcard_match->host_port;
        rewritten = true;
    }
    unlock(&inet_nat_lock);
    return rewritten;
}

// Rewrites a received source address (127.0.0.1:<host port> of a NAT'd
// socket) back to the guest endpoint the sender is known as.
void inet_nat_rewrite_src(struct fd *sock, void *sockaddr) {
    struct sockaddr_in *sin = sockaddr;
    if (sin->sin_family != AF_INET || sin->sin_addr.s_addr != htonl(INADDR_LOOPBACK))
        return;
    lock(&inet_nat_lock, 0);
    struct inet_nat_entry *entry;
    list_for_each_entry(&inet_nat_table, entry, list) {
        if (entry->type != sock->socket.type || entry->host_port != sin->sin_port)
            continue;
        if (entry->guest_addr != htonl(INADDR_ANY))
            sin->sin_addr.s_addr = entry->guest_addr;
        sin->sin_port = entry->guest_port;
        break;
    }
    unlock(&inet_nat_lock);
}

void inet_nat_remove_owner(struct fd *fd) {
    lock(&inet_nat_lock, 0);
    struct inet_nat_entry *entry, *tmp;
    list_for_each_entry_safe(&inet_nat_table, entry, tmp, list) {
        if (entry->owner == fd) {
            list_remove(&entry->list);
            free(entry);
        }
    }
    unlock(&inet_nat_lock);
}

// A host-side service that guests reach at a loopback endpoint the host
// cannot give it -- the app's DNS relay, at 127.0.0.53:53 like
// systemd-resolved's stub, while it really listens on 127.0.0.1:<ephemeral>.
// Registered as if a guest had bound it, with no guest socket as owner, so
// the same edge rewriting applies: guest sends to the endpoint reach the
// host port, and replies read as coming from the endpoint. Network byte
// order throughout; `type` is the guest's SOCK_*_ value.
int inet_nat_register_host(uint32_t guest_addr, uint16_t guest_port, uint16_t host_port, int type) {
    struct inet_nat_entry *entry = malloc(sizeof(*entry));
    if (entry == NULL)
        return _ENOMEM;
    entry->guest_addr = guest_addr;
    entry->guest_port = guest_port;
    entry->host_port = host_port;
    entry->type = type;
    entry->reuseport = false;
    entry->owner = NULL;
    lock(&inet_nat_lock, 0);
    struct inet_nat_entry *other;
    list_for_each_entry(&inet_nat_table, other, list) {
        if (other->guest_port != guest_port || other->type != type)
            continue;
        if (other->guest_addr == guest_addr || other->guest_addr == htonl(INADDR_ANY)) {
            unlock(&inet_nat_lock);
            free(entry);
            return _EADDRINUSE;
        }
    }
    list_add_tail(&inet_nat_table, &entry->list);
    unlock(&inet_nat_lock);
    return 0;
}

void inet_nat_unregister_host(uint32_t guest_addr, uint16_t guest_port, int type) {
    lock(&inet_nat_lock, 0);
    struct inet_nat_entry *entry, *tmp;
    list_for_each_entry_safe(&inet_nat_table, entry, tmp, list) {
        if (entry->owner == NULL && entry->guest_addr == guest_addr &&
                entry->guest_port == guest_port && entry->type == type) {
            list_remove(&entry->list);
            free(entry);
        }
    }
    unlock(&inet_nat_lock);
}
