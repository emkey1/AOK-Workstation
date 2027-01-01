#include "fs/sock/sock_internal.h"
#include "fs/sock/filter.h"
#include "fs/net_stack.h"
#include "kernel/ns_ckpt.h"

// A socket is described well enough to be BUILT again, never photographed --
// the host object belongs to this process and does not outlive it. On iOS it
// does not even outlive a suspension: the system tears connected sockets down
// while the app is frozen, which is what the ENOTCONN->ECONNRESET translation
// above exists to report. So a connection that cannot be resumed comes back
// hung up rather than costing the whole session. See fs/sock_ckpt.h.

const char *sock_ckpt_state_name(uint32_t state) {
    switch (state) {
        case SOCK_CKPT_FRESH: return "fresh";
        case SOCK_CKPT_BOUND: return "bound";
        case SOCK_CKPT_LISTEN: return "listen";
        case SOCK_CKPT_NETLINK: return "netlink";
        case SOCK_CKPT_HUNGUP: return "hungup";
        case SOCK_CKPT_PAIR: return "pair";
        case SOCK_CKPT_PACKET: return "packet";
    }
    return "?";
}

// Did a bind() actually put this socket somewhere? A socket that has never
// been bound still answers getsockname -- with the wildcard address and port
// zero -- so the presence of a name proves nothing and the port is the test.
static bool sock_ckpt_addr_is_bound(const void *addr, socklen_t len) {
    const struct sockaddr *sa = addr;
    if (len < (socklen_t) sizeof(sa->sa_family))
        return false;
    if (sa->sa_family == AF_INET && len >= (socklen_t) sizeof(struct sockaddr_in))
        return ((const struct sockaddr_in *) addr)->sin_port != 0;
    if (sa->sa_family == AF_INET6 && len >= (socklen_t) sizeof(struct sockaddr_in6))
        return ((const struct sockaddr_in6 *) addr)->sin6_port != 0;
    return false;
}

// What only the host socket knows. A receive with a timeout waited for ever
// after a restore, and a connection was no longer kept alive.
static const struct {
    int level, option;
} host_options[] = {
    {IPPROTO_IPV6, IPV6_V6ONLY},        // first: sock_ckpt_rebuild wants it early
    {SOL_SOCKET, SO_RCVTIMEO}, {SOL_SOCKET, SO_SNDTIMEO}, {SOL_SOCKET, SO_LINGER},
    {SOL_SOCKET, SO_BROADCAST}, {SOL_SOCKET, SO_KEEPALIVE}, {SOL_SOCKET, SO_DONTROUTE},
    {SOL_SOCKET, SO_OOBINLINE}, {SOL_SOCKET, SO_RCVLOWAT},
    {IPPROTO_TCP, TCP_NODELAY}, {IPPROTO_TCP, TCP_KEEPINTVL}, {IPPROTO_TCP, TCP_KEEPCNT},
#if defined(__APPLE__)
    {IPPROTO_TCP, TCP_KEEPALIVE}, {IPPROTO_TCP, TCP_NOPUSH}, {IPPROTO_IP, IP_BOUND_IF},
    {IPPROTO_IP, IP_RECVPKTINFO},
#else
    {IPPROTO_TCP, TCP_KEEPIDLE}, {IPPROTO_TCP, TCP_CORK}, {IPPROTO_IP, IP_PKTINFO},
#endif
    {IPPROTO_IP, IP_TTL}, {IPPROTO_IP, IP_TOS}, {IPPROTO_IP, IP_RECVTTL}, {IPPROTO_IP, IP_RECVTOS},
    {IPPROTO_IP, IP_MULTICAST_TTL}, {IPPROTO_IP, IP_MULTICAST_LOOP}, {IPPROTO_IP, IP_MULTICAST_IF},
    {IPPROTO_IPV6, IPV6_UNICAST_HOPS}, {IPPROTO_IPV6, IPV6_TCLASS},
    {IPPROTO_IPV6, IPV6_RECVHOPLIMIT}, {IPPROTO_IPV6, IPV6_RECVTCLASS},
#ifdef IPV6_RECVPKTINFO
    {IPPROTO_IPV6, IPV6_RECVPKTINFO},
#else
    {IPPROTO_IPV6, 61},     // Darwin's headers hide it (sock_opt_to_real)
#endif
    {IPPROTO_IPV6, IPV6_MULTICAST_HOPS}, {IPPROTO_IPV6, IPV6_MULTICAST_LOOP},
    {IPPROTO_IPV6, IPV6_MULTICAST_IF},
};
#define HOST_OPTIONS (sizeof(host_options) / sizeof(host_options[0]))
_Static_assert(HOST_OPTIONS <= sizeof(((struct sock_ckpt_desc *) 0)->host) /
               sizeof(((struct sock_ckpt_desc *) 0)->host[0]), "struct sock_ckpt_desc's host[]");

static bool host_option_get(int fd, size_t i, void *value, socklen_t *len) {
    *len = sizeof(((struct sock_ckpt_desc *) 0)->host[0].value);
    return getsockopt(fd, host_options[i].level, host_options[i].option, value, len) == 0;
}

// Only what the new socket does not have already: setting an option is not
// always free of anything else.
static void host_option_put(int fd, size_t i, const struct sock_ckpt_desc *desc) {
    uint8_t now[sizeof(desc->host[0].value)];
    socklen_t len, want = desc->host[i].len;
    if (want == 0 || want > sizeof(now) || !host_option_get(fd, i, now, &len) ||
            (len == want && memcmp(now, desc->host[i].value, len) == 0))
        return;
    (void) setsockopt(fd, host_options[i].level, host_options[i].option, desc->host[i].value, want);
}

// The options a rebuild would otherwise lose; see sock_ckpt_desc.
static int64_t timeo_ns(struct timespec t) {
    return t.tv_sec > INT64_MAX / 1000000000 - 1 ? INT64_MAX : (int64_t) t.tv_sec * 1000000000 + t.tv_nsec;
}
static struct timespec ns_timeo(int64_t ns) {
    return (struct timespec) {.tv_sec = ns / 1000000000, .tv_nsec = ns % 1000000000};
}

static void sock_ckpt_capture_options(struct fd *sock, struct sock_ckpt_desc *out) {
    out->passcred = sock->socket.unix_passcred ? 1 : 0;
    lock(&peer_lock, 0);
    out->peer_left = sock->socket.unix_peer_known ? 1 : 0;
    // (Without the NUL of a path that fills it.)
    out->peer_left_len = sock->socket.unix_peer_name_len < sizeof(out->peer_left_name) ?
        sock->socket.unix_peer_name_len : sizeof(out->peer_left_name);
    memcpy(out->peer_left_name, sock->socket.unix_peer_name, sizeof(out->peer_left_name));
    unlock(&peer_lock);
    _Static_assert(sizeof(out->kept) == SOCKOPT_KEPT_MAX * sizeof(struct sockopt_kept), "one layout");
    struct sockopt_kept kept[SOCKOPT_KEPT_MAX];
    out->kept_count = sockopt_kept_list(sock, kept);
    memcpy(out->kept, kept, out->kept_count * sizeof(kept[0]));
    _Static_assert(sizeof(out->mcast) == SOCK_MCAST_MAX * sizeof(struct sock_mcast), "one layout");
    struct sock_mcast mcast[SOCK_MCAST_MAX];
    out->mcast_count = sock_mcast_list(sock, mcast);
    out->mcast_if = sock->socket.mcast_if;
    memcpy(out->mcast, mcast, out->mcast_count * sizeof(mcast[0]));
    _Static_assert(sizeof(out->filter[0]) == sizeof(struct sock_filter_op), "one layout");
    struct sock_filter_op filter[sizeof(out->filter) / sizeof(out->filter[0])] = {{0}};
    const bool packet = sock->socket.packet != NULL;
    _Static_assert(sizeof(out->packet_option) >= PACKET_OPTIONS_ * sizeof(int32_t), "room for all");
    if (packet)
        packet_options(sock, out->packet_option, false);
    out->filter_count = packet ? packet_filter_get(sock, filter, sizeof(filter) / sizeof(filter[0])) :
        dgram_filter_get(sock, filter, sizeof(filter) / sizeof(filter[0]));
    if (out->filter_count > sizeof(filter) / sizeof(filter[0])) {
        filter[0] = (struct sock_filter_op) {.code = 0x06}; // (return none of it)
        out->filter_count = 1;
    }
    memcpy(out->filter, filter, sizeof(filter));
    out->so_rcvbuf = sock->socket.so_rcvbuf;
    out->so_sndbuf = sock->socket.so_sndbuf;
    out->so_rcvbuf_set = sock->socket.so_rcvbuf_set ? 1 : 0;
    out->so_sndbuf_set = sock->socket.so_sndbuf_set ? 1 : 0;
    __typeof__(sock->socket) *s = &sock->socket;
    out->own.reuseaddr = s->reuseaddr;
    out->own.reuseport = s->reuseport;
    out->own.ip_recverr = s->ip_recverr;
    out->own.ipv6_recverr = s->ipv6_recverr;
    out->own.ip_retopts = s->ip_retopts;
    out->own.icmp6_filter_valid = s->icmp6_filter_valid;
    memcpy(out->own.icmp6_filter, s->icmp6_filter, sizeof(out->own.icmp6_filter));
    out->own.defer_accept = s->tcp_defer_accept;
    out->own.syncnt = s->tcp_syncnt;
    out->own.linger2 = s->tcp_linger2;
    out->own.window_clamp = s->tcp_window_clamp;
    out->own.user_timeout = s->tcp_user_timeout;
    out->own.quickack = s->tcp_quickack;
    out->own.quickack_set = s->tcp_quickack_set;
    out->own.maxseg = s->tcp_maxseg;
    out->own.fastopen = s->tcp_fastopen;
    out->own.priority = s->so_priority;
    out->own.mark = s->so_mark;
    out->own.busy_poll = s->so_busy_poll;
    out->own.busy_poll_budget = s->so_busy_poll_budget;
    out->own.prefer_busy_poll = s->so_prefer_busy_poll;
    out->own.no_check = s->so_no_check;
    out->own.incoming_cpu = s->so_incoming_cpu;
    out->own.peek_off = s->so_peek_off;
    memcpy(out->own.congestion, s->tcp_congestion, sizeof(out->own.congestion));
    memcpy(out->own.device, s->so_bindtodevice, sizeof(out->own.device));
    if (s->domain == AF_NETLINK_) {
        lock(&s->netlink_reply_lock, 0);
        out->own.netlink_rcvbuf = s->netlink_rcvbuf;
        out->own.netlink_sndbuf = s->netlink_sndbuf;
        out->own.rcvtimeo_set = s->netlink_rcvtimeo_set;
        out->own.sndtimeo_set = s->netlink_sndtimeo_set;
        out->own.rcvtimeo_ns = timeo_ns(s->netlink_rcvtimeo);
        out->own.sndtimeo_ns = timeo_ns(s->netlink_sndtimeo);
        unlock(&s->netlink_reply_lock);
    }
    if (sock->real_fd < 0)
        return;
    for (size_t i = 0; i < HOST_OPTIONS && out->domain != AF_NETLINK_; i++) {
        socklen_t got;
        if (host_option_get(sock->real_fd, i, out->host[i].value, &got))
            out->host[i].len = got;
    }
    int v = 0;
    socklen_t len = sizeof(v);
    if (sock->socket.so_rcvbuf_set &&
            getsockopt(sock->real_fd, SOL_SOCKET, SO_RCVBUF, &v, &len) == 0)
        out->host_rcvbuf = v;
    len = sizeof(v);
    if (sock->socket.so_sndbuf_set &&
            getsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &v, &len) == 0)
        out->host_sndbuf = v;
}

int sock_ckpt_renew_tcp(struct fd *sock) {
    struct sock_ckpt_desc *was = calloc(1, sizeof(*was));
    if (was == NULL)
        return _ENOMEM;
    // (A connection finished both ways has none left to tell: they start afresh.)
    sock_ckpt_capture_options(sock, was);
    const int old = sock->real_fd, flags = fcntl(old, F_GETFL);
    // (One of a private network's is of the host's unix family: sock_net_private_new.)
    int fresh = socket(sock->socket.net_emul ? AF_UNIX : sock_family_to_real(sock->socket.domain), SOCK_STREAM, 0);
    int err = fresh < 0 ? errno_map() : 0;
    if (fresh >= 0 && sock->socket.net_emul) {
        (void) setsockopt(fresh, SOL_SOCKET, SO_SNDBUF, &(int) {262144}, sizeof(int));
        (void) setsockopt(fresh, SOL_SOCKET, SO_RCVBUF, &(int) {262144}, sizeof(int));
    }
    if (fresh >= 0) {
        for (size_t i = 0; i < HOST_OPTIONS; i++)
            host_option_put(fresh, i, was);
        sock->socket.host_reuse_ours = true;
        // (Linux's never gave its port up, so what its connections left there does not
        // keep it from it. Who may share one is sock_bound_inet_conflicts' to say.)
        (void) setsockopt(fresh, SOL_SOCKET, SO_REUSEADDR, &(int) {1}, sizeof(int));
        if (was->own.reuseport)
            (void) setsockopt(fresh, SOL_SOCKET, SO_REUSEPORT, &(int) {1}, sizeof(int));
        if (was->host_rcvbuf > 0)
            (void) setsockopt(fresh, SOL_SOCKET, SO_RCVBUF, &was->host_rcvbuf, sizeof(int));
        if (was->host_sndbuf > 0)
            (void) setsockopt(fresh, SOL_SOCKET, SO_SNDBUF, &was->host_sndbuf, sizeof(int));
        if (flags >= 0)
            (void) fcntl(fresh, F_SETFL, flags);
        const struct linger reset = {.l_onoff = 1, .l_linger = 0};
        if (!sock->socket.listening)
            (void) setsockopt(old, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset));
        if (dup2(fresh, old) < 0)
            err = errno_map();
        close(fresh);
    }
    free(was);
    return err;
}

void sock_ckpt_apply_options(struct fd *sock, const struct sock_ckpt_desc *desc) {
    if (sock == NULL || sock->ops != &socket_fdops)
        return;
    sock->socket.unix_passcred = desc->passcred != 0;
    if (sock_is_unix_dgram(sock))
        unix_dgram_shut(sock, (uint8_t) (desc->shut & 3));
    if (desc->peer_left && desc->peer_left_len <= sizeof(desc->peer_left_name)) {
        sock->socket.unix_peer_name_len = (uint8_t) desc->peer_left_len;
        memcpy(sock->socket.unix_peer_name, desc->peer_left_name, sizeof(desc->peer_left_name));
        sock->socket.unix_peer_known = true;
    }
    struct sockopt_kept kept[SOCKOPT_KEPT_MAX];
    memcpy(kept, desc->kept, sizeof(kept));
    sockopt_kept_restore(sock, kept, desc->kept_count);
    const bool packet = sock->socket.packet != NULL;
    if (packet) {
        int32_t option[sizeof(desc->packet_option) / sizeof(desc->packet_option[0])];
        memcpy(option, desc->packet_option, sizeof(option));
        packet_options(sock, option, true);
    }
    const unsigned filter_count = desc->filter_count;
    if (filter_count != 0 && filter_count <= sizeof(desc->filter) / sizeof(desc->filter[0]) &&
            (packet || sock_is_udp(sock) || sock_is_icmp(sock))) {
        struct sock_filter_op *ops = calloc(filter_count, sizeof(*ops));
        if (ops != NULL)
            memcpy(ops, desc->filter, filter_count * sizeof(*ops));
        if (ops == NULL || sock_filter_check(ops, filter_count) < 0)
            free(ops);
        else if (packet)
            (void) packet_filter_set(sock, ops, filter_count);
        else
            (void) dgram_filter_set(sock, ops, filter_count);
    }
    if (desc->so_rcvbuf_set) {
        sock->socket.so_rcvbuf = desc->so_rcvbuf;
        sock->socket.so_rcvbuf_set = true;
    }
    if (desc->so_sndbuf_set) {
        sock->socket.so_sndbuf = desc->so_sndbuf;
        sock->socket.so_sndbuf_set = true;
    }
    __typeof__(sock->socket) *s = &sock->socket;
    s->reuseaddr = desc->own.reuseaddr != 0;
    s->reuseport = desc->own.reuseport != 0;
    s->ip_recverr = desc->own.ip_recverr != 0;
    s->ipv6_recverr = desc->own.ipv6_recverr != 0;
    sock_errq_option(sock);
    s->ip_retopts = desc->own.ip_retopts != 0;
    s->icmp6_filter_valid = desc->own.icmp6_filter_valid != 0;
    memcpy(s->icmp6_filter, desc->own.icmp6_filter, sizeof(s->icmp6_filter));
    s->tcp_defer_accept = desc->own.defer_accept;
    s->tcp_syncnt = desc->own.syncnt;
    s->tcp_linger2 = desc->own.linger2;
    s->tcp_window_clamp = desc->own.window_clamp;
    s->tcp_user_timeout = desc->own.user_timeout;
    s->tcp_quickack = desc->own.quickack;
    s->tcp_quickack_set = desc->own.quickack_set != 0;
    s->tcp_maxseg = desc->own.maxseg;
    s->tcp_fastopen = desc->own.fastopen;
    s->so_priority = desc->own.priority;
    s->so_mark = desc->own.mark;
    s->so_busy_poll = desc->own.busy_poll;
    s->so_busy_poll_budget = desc->own.busy_poll_budget;
    s->so_prefer_busy_poll = desc->own.prefer_busy_poll != 0;
    s->so_no_check = desc->own.no_check != 0;
    s->so_incoming_cpu = desc->own.incoming_cpu;
    s->so_peek_off = desc->own.peek_off;
    memcpy(s->tcp_congestion, desc->own.congestion, sizeof(s->tcp_congestion));
    memcpy(s->so_bindtodevice, desc->own.device, sizeof(s->so_bindtodevice));
    if (s->domain == AF_NETLINK_) {
        lock(&s->netlink_reply_lock, 0);
        s->netlink_rcvbuf = desc->own.netlink_rcvbuf;
        s->netlink_sndbuf = desc->own.netlink_sndbuf;
        s->netlink_rcvtimeo_set = desc->own.rcvtimeo_set != 0;
        s->netlink_sndtimeo_set = desc->own.sndtimeo_set != 0;
        s->netlink_rcvtimeo = ns_timeo(desc->own.rcvtimeo_ns);
        s->netlink_sndtimeo = ns_timeo(desc->own.sndtimeo_ns);
        unlock(&s->netlink_reply_lock);
    }
    if (sock->real_fd < 0)
        return;
    // Not on what stands in for a connection that is gone, which is of another
    // family, but for how long to wait on it.
    for (size_t i = 0; i < HOST_OPTIONS; i++)
        if (desc->state != SOCK_CKPT_HUNGUP || host_options[i].level == SOL_SOCKET)
            host_option_put(sock->real_fd, i, desc);
    if (desc->state != SOCK_CKPT_HUNGUP) {
        struct sock_mcast mcast[SOCK_MCAST_MAX];
        memcpy(mcast, desc->mcast, sizeof(mcast));
        sock_mcast_restore(sock, mcast, desc->mcast_count);
        sock->socket.mcast_if = desc->mcast_if;
    }
    // Best effort, as the original setsockopt was: the host's own limits are
    // its business, and a refusal here costs an option, not the socket.
    if (desc->host_rcvbuf > 0) {
        int v = desc->host_rcvbuf;
        (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof(v));
    }
    if (desc->host_sndbuf > 0) {
        int v = desc->host_sndbuf;
        (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof(v));
    }
}

struct net_namespace *sock_ckpt_net_ns(const struct fd *fd) {
    return fd->ops == &socket_fdops ? fd->socket.net_ns : NULL;
}

const char *sock_ckpt_name_at(const struct fd *fd) {
    return fd->ops == &socket_fdops && fd->socket.domain == AF_LOCAL_ ? fd->socket.unix_name_at : NULL;
}

int sock_ckpt_describe(struct fd *sock, struct sock_ckpt_desc *out) {
    if (sock == NULL || sock->ops != &socket_fdops)
        return _EINVAL;
    memset(out, 0, sizeof(*out));
    out->domain = sock->socket.domain;
    out->type = sock->socket.type;
    out->protocol = sock->socket.protocol;
    if (sock->real_fd >= 0) {
        int flags = fcntl(sock->real_fd, F_GETFL);
        out->nonblock = (flags >= 0 && (flags & O_NONBLOCK)) ? 1 : 0;
    }
    sock_ckpt_capture_options(sock, out);
    out->net_ns = sock->socket.net_ns != NULL ? sock->socket.net_ns->inode : 0;
    if (sock->socket.domain == AF_LOCAL_)
        out->shut = atomic_load(&sock->socket.shut);

    // Netlink is emulated end to end (real_fd < 0), so there is no host object
    // to have lost and the rebuild is exact -- port id included, because that
    // is the address the guest knows this socket by.
    if (sock->socket.domain == AF_NETLINK_) {
        out->state = SOCK_CKPT_NETLINK;
        out->netlink_port_id = sock->socket.netlink_port_id;
        out->netlink_groups = sock->socket.netlink_groups;
        return 0;
    }
    if (sock->socket.packet != NULL) {
        struct sockaddr_ll_ name;
        uint_t len;
        packet_name(sock, &name, &len);
        memcpy(out->addr, &name, sizeof(name));
        out->addr_len = sizeof(name);
        out->state = SOCK_CKPT_PACKET;
        return 0;
    }
    if (sock->real_fd < 0) {
        out->state = SOCK_CKPT_HUNGUP;
        return 0;
    }
    // Connected to another socket in this image: rebuilt as a connected pair.
    // unix_peer is set for a socketpair and for both sides of a connect/accept
    // (the cookie handshake), and cleared when either end closes, so a live
    // link means the other end is held by a process in the image too.
    if (sock->socket.domain == AF_LOCAL_) {
        lock(&peer_lock, 0);
        struct fd *peer = sock->socket.unix_peer;
        if (peer != NULL) {
            uintptr_t a = (uintptr_t) sock, b = (uintptr_t) peer;
            out->state = SOCK_CKPT_PAIR;
            out->pair_cookie = (uint64_t) (a < b ? a : b);
            out->pair_end = a < b ? 0 : 1;
            out->cred_pid = sock->socket.unix_cred.pid;
            out->cred_uid = sock->socket.unix_cred.uid;
            out->cred_gid = sock->socket.unix_cred.gid;
            out->peer_pid = sock->socket.unix_peer_cred.pid;
            out->peer_uid = sock->socket.unix_peer_cred.uid;
            out->peer_gid = sock->socket.unix_peer_cred.gid;
            out->peer_cred_valid = sock->socket.unix_peer_cred_valid ? 1 : 0;
            size_t name_len = sock->socket.unix_name_len;
            if (name_len > 0 && name_len <= sizeof(out->addr)) {
                memcpy(out->addr, sock->socket.unix_name, name_len);
                out->addr_len = (uint32_t) name_len;
            }
        }
        unlock(&peer_lock);
        if (peer != NULL)
            return 0;
        // One whose other end has closed. An accepted one has its listener's name, and
        // bound again it would be what that name reaches, and the listener not:
        // dockerd's API was gone after a restore.
        if (sock->socket.type != SOCK_DGRAM_ && sock->socket.unix_peer_known && !sock->socket.listening) {
            out->state = SOCK_CKPT_HUNGUP;
            return 0;
        }
        struct ucred_ cred;
        uint32_t id;
        if (unix_listener_ckpt(sock, &id, &cred)) {
            out->cred_pid = cred.pid;
            out->cred_uid = cred.uid;
            out->cred_gid = cred.gid;
            out->dgram_id = sock_is_unix_dgram(sock) ? id : 0;
        }
        if (sock_is_unix_dgram(sock) && sock->socket.dgram_peer_set) {
            out->dgram_set = 1;
            out->dgram_peer = unix_dgram_ckpt_peer(sock);
        }
    }
    // Connected: the far end is a process somewhere else, which will not be
    // there on the way back.
    char peer[SOCK_CKPT_ADDR_MAX];
    socklen_t peer_len = sizeof(peer);
    if (!out->dgram_set && getpeername(sock->real_fd, (struct sockaddr *) peer, &peer_len) == 0) {
        out->state = SOCK_CKPT_HUNGUP;
        return 0;
    }
    // A bound AF_LOCAL socket is rebuilt from its GUEST path, not from the
    // host address: the host path is an ishsock name allocated per run
    // (unix_host_sun_path) and means nothing on the way back, while the guest
    // path is the name every client knows. Stored in `addr` -- see the note on
    // that field for why one buffer carries two different things.
    //
    // This used to come back hung up, on the reasoning that it cost "that
    // socket rather than the session". For tmux the socket IS the session:
    // its server's listener came back hung up and the server exited 1 within a
    // dozen syscalls of resuming, taking every window with it.
    if (sock->socket.domain == AF_LOCAL_) {
        size_t name_len = sock->socket.unix_name_len;
        if (name_len == 0 || name_len > sizeof(out->addr)) {
            // Never bound, and not connected either, or by name alone; or a name
            // too long to be one we wrote.
            out->state = name_len == 0 ? SOCK_CKPT_FRESH : SOCK_CKPT_HUNGUP;
            return 0;
        }
        memcpy(out->addr, sock->socket.unix_name, name_len);
        out->addr_len = (uint32_t) name_len;
        out->state = sock->socket.listening ? SOCK_CKPT_LISTEN : SOCK_CKPT_BOUND;
        if (out->state == SOCK_CKPT_LISTEN)
            out->backlog = sock->sockrestart.backlog > 0
                    ? (uint32_t) sock->sockrestart.backlog : 128;
        // The node's mode and ownership, as they are now -- after whatever
        // chmod/chown the daemon did once it had bound. Whatever socket node
        // sits at the path is the one every client meets, and the one the
        // rebuild's bind replaces, so it is the one described -- even when it
        // is not this socket's own node (unix_name_inode), which happens only
        // if the daemon unlinked or replaced its path while still bound. The
        // rebuild takes the path back in that case too.
        if (sock->socket.unix_name[0] != '\0') {
            char path[sizeof(sock->socket.unix_name) + 1];
            memcpy(path, sock->socket.unix_name, name_len);
            path[name_len] = '\0';
            struct statbuf st;
            const char *at = sock->socket.unix_name_at;
            if ((at != NULL ? generic_lstat_realroot(at, &st) :
                        generic_statat(AT_PWD, path, &st, AT_SYMLINK_NOFOLLOW_)) >= 0 &&
                    S_ISSOCK(st.mode)) {
                out->node_known = 1;
                out->node_mode = st.mode & 07777;
                out->node_uid = st.uid;
                out->node_gid = st.gid;
            }
        }
        return 0;
    }
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_) {
        out->state = SOCK_CKPT_HUNGUP;
        return 0;
    }

    if (sock_net_private_inet(sock)) {
        // One of a private namespace's: what it is bound to is in the kernel alone.
        out->net_emul = sock->socket.net_emul;
        out->net_icmp = sock->socket.net_emul_icmp;
        out->net_icmp_filter = sock->socket.net_emul_icmp_filter;
        out->net_v6only = sock->socket.net_emul_v6only;
        if (sock->socket.net_emul_peer_set && !sock->socket.net_emul_icmp) {
            out->state = SOCK_CKPT_HUNGUP;
            return 0;
        }
        out->state = SOCK_CKPT_FRESH;
        if (sock->socket.bind_deferred) {
            out->addr_len = sock->socket.deferred_addr_len < sizeof(out->addr) ?
                sock->socket.deferred_addr_len : sizeof(out->addr);
            memcpy(out->addr, sock->socket.deferred_addr, out->addr_len);
            out->state = sock->socket.listening ? SOCK_CKPT_LISTEN : SOCK_CKPT_BOUND;
        }
    } else if (net_main_ckpt_addr(sock, out->addr, &out->addr_len)) {
        out->by_tun = 1;
        out->state = sock->socket.listening ? SOCK_CKPT_LISTEN : SOCK_CKPT_BOUND;
    } else if (sock->socket.bind_deferred) {
        // Not on the host yet (see sock_bind_materialize), so what bind() was
        // told is the only record of where this socket goes.
        uint32_t len = sock->socket.deferred_addr_len;
        if (len > sizeof(out->addr))
            len = sizeof(out->addr);
        memcpy(out->addr, sock->socket.deferred_addr, len);
        out->addr_len = len;
        out->state = SOCK_CKPT_BOUND;
    } else {
        socklen_t len = sizeof(out->addr);
        if (getsockname(sock->real_fd, (struct sockaddr *) out->addr, &len) == 0 &&
                sock_ckpt_addr_is_bound(out->addr, len)) {
            out->addr_len = (uint32_t) len;
            out->state = sock->socket.listening ? SOCK_CKPT_LISTEN : SOCK_CKPT_BOUND;
        } else {
            memset(out->addr, 0, sizeof(out->addr));
            out->state = SOCK_CKPT_FRESH;
        }
    }
    if (out->state == SOCK_CKPT_LISTEN)
        out->backlog = sock->sockrestart.backlog > 0
                ? (uint32_t) sock->sockrestart.backlog : 128;
    return 0;
}

// A descriptor whose peer is already gone. A socketpair with one end closed is
// exactly that, and it behaves correctly everywhere it matters: read gives 0,
// write gives EPIPE, and poll gives POLLIN|POLLHUP -- so a select loop wakes,
// reads the end-of-file and closes, which is what every program already does
// when a peer disappears. A plain unconnected socket would NOT do that: it
// polls WRITABLE, and the loop spins forever.
static struct fd *sock_ckpt_hungup_fd(const struct sock_ckpt_desc *desc, int *err) {
    int pair[2];
    int real_type = desc->type == SOCK_DGRAM_ ? SOCK_DGRAM : SOCK_STREAM;
    if (socketpair(AF_UNIX, real_type, 0, pair) < 0) {
        *err = errno_map();
        return NULL;
    }
    close(pair[1]);
    struct fd *fd = sock_fd_adopt(pair[0], desc->domain, desc->type, desc->protocol);
    if (fd == NULL) {
        close(pair[0]);
        *err = _ENOMEM;
        return NULL;
    }
    fd->socket.ckpt_hungup = true;
    // NOT conn_dead. That marker means "iOS killed this connection and there is
    // nothing left to read", and sock_poll answers it with POLL_ERR|POLL_HUP
    // and DELIBERATELY no POLL_READ, so a poll loop is not told to read
    // something that will only error. This socket is the other case: its peer
    // is closed and there IS an end-of-file waiting, which is what a restore
    // wants the guest to read. Measured: with conn_dead set, poll returned
    // 0x18 (HUP|ERR) and a program waiting for POLLIN before reading never
    // read the EOF it was being told about -- the exact failure
    // docs/historical/build_555_musts.md item 4 describes.
    return fd;
}

// Why the last rebuild could not put a socket back. The printks below go to
// fd 555, which nothing on a device reads, so a listener that came back hung
// up looked exactly like one that came back listening until something tried
// to connect -- an iPad's sshd after a resume.
static char sock_ckpt_failure[160];

const char *sock_ckpt_rebuild_failure(void) {
    return sock_ckpt_failure[0] != '\0' ? sock_ckpt_failure : NULL;
}

static void sock_ckpt_note_failure(const struct sock_ckpt_desc *desc,
        const char *what, int host_errno) {
    char host[INET6_ADDRSTRLEN] = "?";
    unsigned port = 0;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    size_t n = desc->addr_len < sizeof(ss) ? desc->addr_len : sizeof(ss);
    memcpy(&ss, desc->addr, n);
    if (n >= sizeof(struct sockaddr_in) && ss.ss_family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *) &ss;
        inet_ntop(AF_INET, &in->sin_addr, host, sizeof(host));
        port = ntohs(in->sin_port);
    } else if (n >= sizeof(struct sockaddr_in6) && ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) &ss;
        inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host));
        port = ntohs(in6->sin6_port);
    }
    snprintf(sock_ckpt_failure, sizeof(sock_ckpt_failure), "%s socket, %s %s port %u: %s",
             sock_ckpt_state_name(desc->state), what, host, port, strerror(host_errno));
}

// Put a bound AF_UNIX socket back where the guest left it.
//
// Replays bind() by GUEST path, which is the only durable name: the host side
// is an ishsock file allocated per run, so the address getsockname gave at
// save time names nothing now. The work the old comment called "separate" is
// the stale node -- the image's filesystem still has the S_IFSOCK the previous
// run created, and unix_socket_get refuses to bind over an existing name. So
// the leftover is removed first, and only when it is a SOCKET: a path that has
// since become a regular file belongs to something else and must not be eaten.
// mkdir -p for the directories above a restored socket's path. Best effort by
// design: a component that already exists, or cannot be made, is not this
// function's problem -- the bind below reports what actually matters.
static void sock_ckpt_make_parents(const char *path) {
    char buf[SOCKADDR_DATA_MAX + 1];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(buf))
        return;
    memcpy(buf, path, n + 1);
    for (char *p = buf + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        generic_mkdirat(AT_PWD, buf, 0755);
        *p = '/';
    }
}

// The directory `at` is in, made the working one, so that its last component alone
// names it. The one there was, or NULL if it is not there.
static struct fd *sock_ckpt_enter_parent(const char *at) {
    char dir[MAX_PATH];
    const char *slash = strrchr(at, '/');
    if (slash == NULL || slash[1] == '\0' || (size_t) (slash - at) >= sizeof(dir))
        return NULL;
    snprintf(dir, sizeof(dir), "%.*s", slash == at ? 1 : (int) (slash - at), at);
    struct fd *parent = generic_open_realroot(dir, O_RDONLY_ | O_DIRECTORY_, 0);
    if (IS_ERR(parent))
        return NULL;
    struct fd *was = current->fs->pwd;
    current->fs->pwd = parent;
    return was;
}

// Local datagram sockets on the way back, by the numbers they had: one is connected to
// another that may come later, and may be connected to it in turn.
static struct ckpt_dgram {
    struct fd *fd;
    uint32_t id, peer;
    bool set;
} *ckpt_dgrams;
static size_t ckpt_dgram_count;

static void sock_ckpt_named_back(struct fd *fd, const struct sock_ckpt_desc *desc) {
    if (desc->nonblock) {
        int flags = fcntl(fd->real_fd, F_GETFL);
        if (flags >= 0)
            fcntl(fd->real_fd, F_SETFL, flags | O_NONBLOCK);
    }
    if (desc->state == SOCK_CKPT_LISTEN || desc->dgram_id != 0) {
        struct ucred_ cred = {.pid = desc->cred_pid, .uid = desc->cred_uid, .gid = desc->cred_gid};
        unix_listener_restore(fd, &cred);
    }
    if (desc->dgram_id == 0 && !desc->dgram_set)
        return;
    struct ckpt_dgram *more = realloc(ckpt_dgrams, (ckpt_dgram_count + 1) * sizeof(*more));
    if (more == NULL)
        return;
    ckpt_dgrams = more;
    more[ckpt_dgram_count++] = (struct ckpt_dgram) {fd, desc->dgram_id, desc->dgram_peer, desc->dgram_set != 0};
}

void sock_ckpt_dgrams_meet(bool meet) {
    for (size_t i = 0; meet && i < ckpt_dgram_count; i++) {
        if (!ckpt_dgrams[i].set)
            continue;
        struct sockaddr_un at = {0};
        socklen_t len = sizeof(at);
        size_t k = 0;
        while (k < ckpt_dgram_count && (ckpt_dgrams[i].peer == 0 || ckpt_dgrams[k].id != ckpt_dgrams[i].peer))
            k++;
        if (k == ckpt_dgram_count || getsockname(ckpt_dgrams[k].fd->real_fd, (struct sockaddr *) &at, &len) < 0 ||
                connect(ckpt_dgrams[i].fd->real_fd, (struct sockaddr *) &at, len) < 0)
            at.sun_path[0] = '\0';      // (to one that is no more: the first send says so)
        unix_dgram_repoint(ckpt_dgrams[i].fd, at.sun_path);
    }
    free(ckpt_dgrams);
    ckpt_dgrams = NULL;
    ckpt_dgram_count = 0;
}

static struct fd *sock_ckpt_rebuild_unix(const struct sock_ckpt_desc *desc, const char *at, int *err) {
    int real_domain = sock_family_to_real((int) desc->domain);
    int real_type = sock_type_to_real((int) desc->type, (int) desc->protocol);
    if (real_domain < 0 || real_type < 0 || (desc->addr_len == 0 && desc->state != SOCK_CKPT_FRESH) ||
            desc->addr_len > sizeof(desc->addr))
        return sock_ckpt_hungup_fd(desc, err);

    int s = sock_host_socket((int) desc->domain, (int) desc->type,
                             (int) desc->protocol, real_domain, real_type);
    if (s < 0) {
        sock_ckpt_note_failure(desc, "socket", errno);
        return sock_ckpt_hungup_fd(desc, err);
    }
    // Adopted BEFORE the bind, because unix_socket_get records the name and
    // the inode on the fd -- it is the bind's bookkeeping, not an afterthought.
    struct fd *fd = sock_fd_adopt(s, (int) desc->domain, (int) desc->type,
                                  (int) desc->protocol);
    if (fd == NULL) {
        close(s);
        *err = _ENOMEM;
        return NULL;
    }
    if (desc->state == SOCK_CKPT_FRESH) {
        sock_ckpt_named_back(fd, desc);
        return fd;
    }

    char path[UNIX_NAME_MAX_ + 1];
    size_t path_size = desc->addr_len;
    if (path_size > UNIX_NAME_MAX_)
        path_size = UNIX_NAME_MAX_;
    memcpy(path, desc->addr, path_size);
    path[path_size] = '\0';

    uint32_t socket_id;
    int e;
    // Where it was, which its name may not lead to now: that can be relative, or by a
    // descriptor (conmon's is /proc/self/fd/<n>/attach). With no such directory, as named.
    const char *name = path;
    struct fd *pwd = path[0] != '\0' && at[0] != '\0' ? sock_ckpt_enter_parent(at) : NULL;
    if (pwd != NULL)
        name = strrchr(at, '/') + 1;
    if (path[0] != '\0') {
        // The directory the socket lives in may not exist yet.
        //
        // Almost every unix socket on a Linux system sits under /run or /tmp,
        // and those are TMPFS: empty on the way back, because a tmpfs is not
        // part of the root the image was taken against. So the bind failed
        // with ENOENT on the PARENT, not on the socket -- and on a real system
        // the daemon that owns the socket would have made the directory itself
        // before binding. Recreated here for the same reason, one component at
        // a time.
        if (pwd == NULL)
            sock_ckpt_make_parents(path);
        struct statbuf stale = {};
        if (generic_statat(AT_PWD, name, &stale, AT_SYMLINK_NOFOLLOW_) >= 0 &&
                (stale.mode & S_IFMT) == S_IFSOCK)
            generic_unlinkat(AT_PWD, name);
        e = unix_socket_get(name, fd, &socket_id, NULL);
    } else {
        // An abstract name has no filesystem node to be stale; it is simply
        // taken again.
        e = unix_abstract_get(path + 1, path_size - 1, fd, &socket_id, NULL);
    }
    // The node as the daemon left it, not as the replayed bind made it.
    // Ownership first: that is the order chown(2) then chmod(2) leave it in.
    if (e >= 0 && path[0] != '\0' && desc->node_known) {
        generic_setattrat(AT_PWD, name, make_attr(uid, (uid_t_) desc->node_uid), false);
        generic_setattrat(AT_PWD, name, make_attr(gid, (uid_t_) desc->node_gid), false);
        generic_setattrat(AT_PWD, name, make_attr(mode, (mode_t_) desc->node_mode), false);
    }
    if (pwd != NULL) {
        fd_close(current->fs->pwd);
        current->fs->pwd = pwd;
    }
    if (e < 0) {
        sock_ckpt_note_failure(desc, "name", -e);
        printk("WARNING: checkpoint: reclaiming unix socket name failed: %d\n", e);
        fd_close(fd);
        return sock_ckpt_hungup_fd(desc, err);
    }
    fd->socket.unix_name_len = (unsigned) path_size;
    memcpy(fd->socket.unix_name, path, path_size);

    struct sockaddr_un un = {};
    size_t host_len = 0;
    if ((e = unix_host_sun_path(socket_id, &un, &host_len)) < 0) {
        sock_ckpt_note_failure(desc, "hostpath", -e);
        fd_close(fd);
        return sock_ckpt_hungup_fd(desc, err);
    }
#ifdef __APPLE__
    un.sun_len = offsetof(struct sockaddr_un, sun_path) + host_len;
#endif
    un.sun_family = PF_LOCAL;
    unlink(un.sun_path);
    if (bind(s, (const struct sockaddr *) &un,
             (socklen_t) (offsetof(struct sockaddr_un, sun_path) + host_len)) < 0) {
        sock_ckpt_note_failure(desc, "bind", errno);
        printk("WARNING: checkpoint: rebinding unix socket failed: %s\n", strerror(errno));
        fd_close(fd);
        return sock_ckpt_hungup_fd(desc, err);
    }
    if (desc->state == SOCK_CKPT_LISTEN) {
        if (listen(s, sock_host_backlog(AF_LOCAL_, (int) desc->backlog)) < 0) {
            sock_ckpt_note_failure(desc, "listen", errno);
            printk("WARNING: checkpoint: relistening unix socket failed: %s\n", strerror(errno));
            fd_close(fd);
            return sock_ckpt_hungup_fd(desc, err);
        }
        fd->socket.listening = true;
        fd->sockrestart.backlog = (int) desc->backlog;
        sockrestart_begin_listen(fd);
    }
    sock_ckpt_named_back(fd, desc);
    return fd;
}

static int sock_ckpt_rebuild_pair_here(const struct sock_ckpt_desc *desc,
                           struct fd **end0, struct fd **end1) {
    *end0 = *end1 = NULL;
    int real_domain = sock_family_to_real((int) desc->domain);
    int real_type = sock_type_to_real((int) desc->type, (int) desc->protocol);
    if (real_domain < 0 || real_type < 0)
        return _EINVAL;
    int pair[2];
    int e;
    if (seqpacket_denied_by_host((int) desc->domain, (int) desc->type, 0)) {
        e = -1;
        errno = EPERM;
    } else {
        e = socketpair(real_domain, real_type, 0, pair);
    }
#if defined(__APPLE__)
    if (e < 0 && unix_seqpacket_fallback_needed((int) desc->domain, (int) desc->type,
                                                0, errno))
        e = socketpair(real_domain, SOCK_STREAM, 0, pair);
#endif
    if (e < 0)
        return errno_map();
    struct fd *a = sock_fd_adopt(pair[0], (int) desc->domain, (int) desc->type,
                                 (int) desc->protocol);
    struct fd *b = a != NULL ? sock_fd_adopt(pair[1], (int) desc->domain,
                                             (int) desc->type,
                                             (int) desc->protocol) : NULL;
    if (a == NULL || b == NULL) {
        if (a != NULL)
            fd_close(a);
        else
            close(pair[0]);
        close(pair[1]);
        return _ENOMEM;
    }
    lock(&peer_lock, 0);
    a->socket.unix_peer = b;
    b->socket.unix_peer = a;
    unlock(&peer_lock);
    *end0 = a;
    *end1 = b;
    return 0;
}

void sock_ckpt_apply_pair_end(struct fd *sock, const struct sock_ckpt_desc *desc) {
    // (The ends of one connected through a file can be in different ones.)
    struct net_namespace *ns, *was = sock->socket.net_ns;
    if (ckpt_ns_net(desc->net_ns, &ns) && ns != was) {
        sock->socket.net_ns = net_ns_retain(ns);
        net_ns_release(was);
    }
    lock(&peer_lock, 0);
    sock->socket.unix_cred.pid = desc->cred_pid;
    sock->socket.unix_cred.uid = desc->cred_uid;
    sock->socket.unix_cred.gid = desc->cred_gid;
    sock->socket.unix_cred.seen = 0;
    sock->socket.unix_peer_cred.pid = desc->peer_pid;
    sock->socket.unix_peer_cred.uid = desc->peer_uid;
    sock->socket.unix_peer_cred.gid = desc->peer_gid;
    sock->socket.unix_peer_cred.seen = 0;
    sock->socket.unix_peer_cred_valid = desc->peer_cred_valid != 0;
    // The name getsockname reports -- an accepted socket's is its listener's
    // path -- restored as a label only: nothing is bound by it.
    if (desc->addr_len > 0 && desc->addr_len <= sizeof(sock->socket.unix_name)) {
        memcpy(sock->socket.unix_name, desc->addr, desc->addr_len);
        sock->socket.unix_name_len = (uint8_t) desc->addr_len;
    }
    // (Done to the host by sock_ckpt_pair_shut, once what was queued is back.)
    if (sock->socket.type != SOCK_DGRAM_)
        atomic_store(&sock->socket.shut, (uint8_t) (desc->shut & 3));
    unlock(&peer_lock);
    if (desc->nonblock && sock->real_fd >= 0) {
        int fl = fcntl(sock->real_fd, F_GETFL);
        if (fl >= 0)
            fcntl(sock->real_fd, F_SETFL, fl | O_NONBLOCK);
    }
}

void sock_ckpt_pair_shut(struct fd *end) {
    lock(&peer_lock, 0);
    if (end->socket.type != SOCK_DGRAM_ && atomic_load(&end->socket.shut) != 0)
        unix_conn_shut_locked(end);
    unlock(&peer_lock);
}

// The host descriptor is made non-blocking for the length of a drain or a
// requeue and put back after. MSG_DONTWAIT is not enough: Darwin's AF_UNIX
// stream send ignores it and sleeps for room -- measured, a restore wedged in
// __sendto for good.
static int sock_ckpt_nonblock(int real_fd) {
    int old = fcntl(real_fd, F_GETFL);
    if (old >= 0 && !(old & O_NONBLOCK))
        fcntl(real_fd, F_SETFL, old | O_NONBLOCK);
    return old;
}
static void sock_ckpt_nonblock_end(int real_fd, int old) {
    if (old >= 0 && !(old & O_NONBLOCK))
        fcntl(real_fd, F_SETFL, old);
}

static int sock_ckpt_requeue_by(int from, int to, const char *blob, size_t len);

// A host socket that sends to this one's name. (Who a datagram is from is in it.)
static int sock_ckpt_to_itself(struct fd *sock) {
    struct sockaddr_un at = {0};
    socklen_t len = sizeof(at);
    if (getsockname(sock->real_fd, (struct sockaddr *) &at, &len) < 0 || at.sun_path[0] == '\0')
        return -1;
    const int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (s >= 0 && connect(s, (struct sockaddr *) &at, len) < 0) {
        close(s);
        return -1;
    }
    return s;
}

char *sock_ckpt_queued(struct fd *sock, size_t *len) {
    *len = 0;
    if (sock->real_fd < 0)
        return NULL;
    lock(&peer_lock, 0);
    bool scm_pending = !list_empty(&sock->socket.unix_scm);
    struct fd *peer = sock->socket.unix_peer;
    int peer_fd = peer != NULL ? peer->real_fd : -1;
    unlock(&peer_lock);
    if (scm_pending)
        printk("WARNING: checkpoint: a socket had descriptors in flight; its "
               "bytes are carried, the descriptors cannot be\n");
    int host_type = 0;
    socklen_t tl = sizeof(host_type);
    getsockopt(sock->real_fd, SOL_SOCKET, SO_TYPE, &host_type, &tl);

    char *blob = NULL;
    size_t used = 0, cap = 0;
    bool oom = false;
#define SOCK_CKPT_PUT(p, n) do { \
        size_t _n = (n); \
        if (!oom && used + _n > cap) { \
            size_t _c = cap ? cap * 2 : 1024; \
            while (_c < used + _n) _c *= 2; \
            char *_b = realloc(blob, _c); \
            if (_b == NULL) oom = true; else { blob = _b; cap = _c; } \
        } \
        if (!oom) { memcpy(blob + used, (p), _n); used += _n; } \
    } while (0)

    if (host_type == SOCK_STREAM) {
        // A stream is peeked: the bytes stay where they are.
        int avail = 0;
        if (ioctl(sock->real_fd, FIONREAD, &avail) < 0 || avail <= 0)
            return NULL;
        char *buf = malloc((size_t) avail);
        if (buf == NULL)
            return NULL;
        ssize_t n = recv(sock->real_fd, buf, (size_t) avail, MSG_PEEK | MSG_DONTWAIT);
        if (n > 0) {
            uint32_t mlen = (uint32_t) n;
            SOCK_CKPT_PUT(&mlen, sizeof(mlen));
            SOCK_CKPT_PUT(buf, (size_t) n);
        }
        free(buf);
    } else {
        // Datagrams cannot be peeked past the first, so the queue is drained
        // and every message sent straight back from the peer, in order, or to its
        // own name. With neither, it is left alone and not carried.
        // No FIONREAD gate: it counts bytes, and a zero-length datagram is a
        // message too.
        int own_fd = -1;
        if (peer_fd < 0 && (!sock_is_unix_dgram(sock) || (own_fd = sock_ckpt_to_itself(sock)) < 0))
            return NULL;
        const int back_fd = own_fd >= 0 ? own_fd : peer_fd;
        char *msg = malloc(65536);
        if (msg == NULL) {
            if (own_fd >= 0)
                close(own_fd);
            return NULL;
        }
        int old_flags = sock_ckpt_nonblock(sock->real_fd);
        for (;;) {
            ssize_t n = recv(sock->real_fd, msg, 65536, MSG_DONTWAIT);
            if (n < 0)
                break;
            // Out of memory, stop taking them: every one taken goes back,
            // this one last, behind whatever was never taken -- reordered,
            // but none lost.
            size_t before = used;
            uint32_t mlen = (uint32_t) n;
            SOCK_CKPT_PUT(&mlen, sizeof(mlen));
            SOCK_CKPT_PUT(msg, (size_t) n);
            if (oom) {
                used = before;
                int of = sock_ckpt_nonblock(back_fd);
                sock_ckpt_requeue_by(back_fd, sock->real_fd, blob, used);
                send(back_fd, msg, (size_t) n, 0);
                sock_ckpt_nonblock_end(back_fd, of);
                used = 0;
                break;
            }
        }
        free(msg);
        sock_ckpt_nonblock_end(sock->real_fd, old_flags);
        if (oom)
            printk("WARNING: checkpoint: out of memory reading a socket's "
                   "datagrams; they are not carried, and are now out of order\n");
        else if (sock_ckpt_requeue_by(back_fd, sock->real_fd, blob, used) < 0)
            printk("WARNING: checkpoint: could not put a socket's datagrams back "
                   "after reading them\n");
        if (own_fd >= 0)
            close(own_fd);
    }
    if (oom) {
        free(blob);
        return NULL;
    }
#undef SOCK_CKPT_PUT
    *len = used;
    return blob;
}

// Never blocks: at a save the machine is frozen and nothing would ever drain
// the other end. A queue that held these bytes once has room for them, but a
// fresh pair's buffers are the host's defaults, so a full one is grown once
// to the size of the whole queue before giving up.
static bool sock_ckpt_grow_buffers(int from, int to_fd, size_t len) {
    int want = len + 4096 > INT_MAX ? INT_MAX : (int) (len + 4096);
    bool grew = false;
    int cur = 0;
    socklen_t cl = sizeof(cur);
    if (getsockopt(from, SOL_SOCKET, SO_SNDBUF, &cur, &cl) == 0 && cur < want &&
            setsockopt(from, SOL_SOCKET, SO_SNDBUF, &want, sizeof(want)) == 0)
        grew = true;
    cl = sizeof(cur);
    if (to_fd >= 0 && getsockopt(to_fd, SOL_SOCKET, SO_RCVBUF, &cur, &cl) == 0 && cur < want &&
            setsockopt(to_fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want)) == 0)
        grew = true;
    return grew;
}

int sock_ckpt_requeue(struct fd *from_peer, const char *blob, size_t len) {
    if (from_peer == NULL || from_peer->real_fd < 0)
        return _EBADF;
    lock(&peer_lock, 0);
    struct fd *to = from_peer->socket.unix_peer;
    int to_fd = to != NULL ? to->real_fd : -1;
    unlock(&peer_lock);
    return sock_ckpt_requeue_by(from_peer->real_fd, to_fd, blob, len);
}

int sock_ckpt_requeue_named(struct fd *sock, const char *blob, size_t len) {
    const int from = sock_is_unix_dgram(sock) ? sock_ckpt_to_itself(sock) : -1;
    if (from < 0)
        return _ENOTCONN;
    const int err = sock_ckpt_requeue_by(from, sock->real_fd, blob, len);
    close(from);
    return err;
}

static int sock_ckpt_requeue_by(int from, int to, const char *blob, size_t len) {
    bool grown = false;
    int err = 0;
    int old_flags = sock_ckpt_nonblock(from);
    size_t at = 0;
    while (at + sizeof(uint32_t) <= len) {
        uint32_t mlen;
        memcpy(&mlen, blob + at, sizeof(mlen));
        at += sizeof(mlen);
        if (mlen > len - at) {
            err = _EINVAL;
            break;
        }
        size_t sent = 0;
        do {
            ssize_t n = send(from, blob + at + sent, mlen - sent,
                             MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if ((errno == EAGAIN || errno == ENOBUFS) && !grown) {
                    grown = true;
                    if (sock_ckpt_grow_buffers(from, to, len))
                        continue;
                }
                err = errno_map();
                break;
            }
            sent += (size_t) n;
        } while (sent < mlen);
        if (err < 0)
            break;
        at += mlen;
    }
    sock_ckpt_nonblock_end(from, old_flags);
    return err;
}

// An inet socket of a private network namespace's, which is `current`'s for now.
static struct fd *sock_ckpt_rebuild_private(const struct sock_ckpt_desc *desc, int *err) {
    struct fd *fd = sock_net_private_new((int) desc->domain, (int) desc->type, (int) desc->protocol,
                                         desc->net_icmp != 0);
    if (IS_ERR(fd)) {
        *err = (int) PTR_ERR(fd);
        return NULL;
    }
    fd->socket.net_emul_v6only = desc->net_v6only != 0;
    fd->socket.net_emul_icmp_filter = desc->net_icmp_filter;
    // (Before the bind, which it decides about.)
    memcpy(fd->socket.so_bindtodevice, desc->own.device, sizeof(fd->socket.so_bindtodevice));
    fd->socket.reuseaddr = desc->own.reuseaddr != 0;
    fd->socket.reuseport = desc->own.reuseport != 0;
    int e = 0;
    if (desc->addr_len != 0) {
        char addr[SOCK_CKPT_ADDR_MAX];
        memcpy(addr, desc->addr, sizeof(addr));
        e = sock_net_private_bind(fd, addr, desc->addr_len);
    }
    if (e == 0 && desc->state == SOCK_CKPT_LISTEN) {
        if (listen(fd->real_fd, desc->backlog > 0 ? (int) desc->backlog : 1) < 0)
            e = errno_map();
        net_emul_listening(fd);
        fd->socket.listening = true;
        fd->sockrestart.backlog = (int) desc->backlog;
    }
    if (e < 0) {
        sock_ckpt_note_failure(desc, "bind", EADDRNOTAVAIL);
        printk("WARNING: checkpoint: rebinding a socket of a private network failed: %d\n", e);
        fd_close(fd);
        return sock_ckpt_hungup_fd(desc, err);
    }
    if (desc->nonblock) {
        int flags = fcntl(fd->real_fd, F_GETFL);
        if (flags >= 0)
            fcntl(fd->real_fd, F_SETFL, flags | O_NONBLOCK);
    }
    return fd;
}

static struct fd *sock_ckpt_rebuild_here(const struct sock_ckpt_desc *desc, const char *at, int *err) {
    if (desc->state == SOCK_CKPT_NETLINK) {
        struct fd *fd = adhoc_fd_create(&socket_fdops);
        if (fd == NULL) {
            *err = _ENOMEM;
            return NULL;
        }
        fd->stat.mode = S_IFSOCK | 0777;
        fd->stat.uid = current != NULL ? current->fsuid : 0;
        fd->stat.gid = current != NULL ? current->fsgid : 0;
        fd->type = S_IFSOCK;
        fd->real_fd = -1;
        fd->socket.domain = desc->domain;
        fd->socket.type = desc->type;
        fd->socket.protocol = desc->protocol;
        sock_init_emulation_defaults(fd);
        fd->socket.netlink_port_id = desc->netlink_port_id != 0
                ? desc->netlink_port_id : netlink_next_port_id();
        fd->socket.netlink_groups = desc->netlink_groups;
        fd->socket.net_ns = net_ns_retain(current_net_ns());
        if (fd->socket.net_ns == NULL) // (as sys_socket has it)
            netlink_notify_register(fd);
        return fd;
    }
    if (desc->state == SOCK_CKPT_PACKET) {
        struct fd *fd = NULL;
        *err = packet_restore(desc->type, desc->addr, &fd);
        return *err < 0 ? NULL : fd;
    }
    if (desc->state == SOCK_CKPT_HUNGUP)
        return sock_ckpt_hungup_fd(desc, err);
    if (desc->domain == AF_LOCAL_)
        return sock_ckpt_rebuild_unix(desc, at, err);
    if (desc->net_emul)
        return sock_ckpt_rebuild_private(desc, err);

    int real_domain = sock_family_to_real((int) desc->domain);
    int real_type = sock_type_to_real((int) desc->type, (int) desc->protocol);
    if (real_domain < 0 || real_type < 0)
        return sock_ckpt_hungup_fd(desc, err);
    int s = sock_host_socket((int) desc->domain, (int) desc->type,
                             (int) desc->protocol, real_domain, real_type);
    if (s < 0) {
        int e = errno;
        sock_ckpt_note_failure(desc, "socket", e);
        printk("WARNING: checkpoint: socket(%d, %d, %d) failed: %s\n",
               real_domain, real_type, desc->protocol, strerror(e));
        return sock_ckpt_hungup_fd(desc, err);
    }
    // The address may still be considered taken -- the same reason
    // sockrestart_on_resume sets these, and here the process that held it may
    // genuinely still be shutting down.
    int reuse = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif
    // Before the bind, which it decides about: an IPv6 port alone, or IPv4's too.
    host_option_put(s, 0, desc);
    // The rules are there already, and one may have had the port listened to.
    if (desc->addr_len != 0 && (desc->domain == AF_INET_ || desc->domain == AF_INET6_))
        net_stack_publish_yield(desc->type == SOCK_STREAM_,
                net_main_port((const struct sockaddr_storage *) desc->addr), 0);
    if (desc->addr_len != 0 && !desc->by_tun &&
            bind(s, (const struct sockaddr *) desc->addr,
                 (socklen_t) desc->addr_len) < 0) {
        int e = errno;
        sock_ckpt_note_failure(desc, "bind", e);
        printk("WARNING: checkpoint: rebinding a restored socket failed: %s\n",
               strerror(e));
        close(s);
        return sock_ckpt_hungup_fd(desc, err);
    }
    if (desc->state == SOCK_CKPT_LISTEN && !desc->by_tun &&
            listen(s, desc->backlog > 0 ? (int) desc->backlog : 128) < 0) {
        int e = errno;
        sock_ckpt_note_failure(desc, "listen", e);
        printk("WARNING: checkpoint: relistening a restored socket failed: %s\n",
               strerror(e));
        close(s);
        return sock_ckpt_hungup_fd(desc, err);
    }
    if (desc->nonblock) {
        int flags = fcntl(s, F_GETFL);
        if (flags >= 0)
            fcntl(s, F_SETFL, flags | O_NONBLOCK);
    }
    struct fd *fd = sock_fd_adopt(s, (int) desc->domain, (int) desc->type,
                                  (int) desc->protocol);
    if (fd == NULL) {
        close(s);
        *err = _ENOMEM;
        return NULL;
    }
    if (desc->by_tun && (net_main_bind(fd, desc->addr) != 0 ||
                (desc->state == SOCK_CKPT_LISTEN && listen(s, desc->backlog > 0 ? (int) desc->backlog : 128) < 0))) {
        sock_ckpt_note_failure(desc, "bind", errno);
        fd_close(fd);
        return sock_ckpt_hungup_fd(desc, err);
    }
    if (desc->state == SOCK_CKPT_LISTEN) {
        fd->socket.listening = true;
        fd->sockrestart.backlog = (int) desc->backlog;
        sockrestart_begin_listen(fd);
    }
    // (There may be a tun it is reached by.)
    if (desc->state == SOCK_CKPT_LISTEN || (desc->state == SOCK_CKPT_BOUND && desc->type == SOCK_DGRAM_))
        net_main_open(fd);
    return fd;
}

// Each in the namespace it was in, which everything that makes a socket reads off the
// task: the restore's, for as long as it takes.
struct fd *sock_ckpt_rebuild(const struct sock_ckpt_desc *desc, const char *at, int *err) {
    *err = 0;
    sock_ckpt_failure[0] = '\0';
    struct net_namespace *ns, *own = current->net_ns;
    if (!ckpt_ns_net(desc->net_ns, &ns)) {
        *err = _EINVAL;
        return NULL;
    }
    current->net_ns = ns;
    struct fd *fd = sock_ckpt_rebuild_here(desc, at, err);
    current->net_ns = own;
    return fd;
}

int sock_ckpt_rebuild_pair(const struct sock_ckpt_desc *desc, struct fd **end0, struct fd **end1) {
    struct net_namespace *ns, *own = current->net_ns;
    if (!ckpt_ns_net(desc->net_ns, &ns))
        return _EINVAL;
    current->net_ns = ns;
    int err = sock_ckpt_rebuild_pair_here(desc, end0, end1);
    current->net_ns = own;
    return err;
}
