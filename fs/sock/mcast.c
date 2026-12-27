#include "fs/sock/sock_internal.h"

// Multicast groups: joining, leaving, and the sources a member takes or
// refuses. Linux has three sets of options for it, and all of them come down to
// one request here (struct sock_mcast): the plain ones, IPv4's with a source,
// and the MCAST_ ones, which name the interface by its index and take an
// address of either family. Go's x/net joins with the last, and they were
// refused, so nothing written in Go heard mDNS or found its peers.
//
// What a socket has joined is kept, because the host does not tell and a
// restored socket is a new one: it has to join again (fs/sock/ckpt.c).

#define IP_UNBLOCK_SOURCE_ 37
#define IP_BLOCK_SOURCE_ 38
#define IP_ADD_SOURCE_MEMBERSHIP_ 39
#define IP_DROP_SOURCE_MEMBERSHIP_ 40
#define MCAST_JOIN_GROUP_ 42
#define MCAST_BLOCK_SOURCE_ 43
#define MCAST_UNBLOCK_SOURCE_ 44
#define MCAST_LEAVE_GROUP_ 45
#define MCAST_JOIN_SOURCE_GROUP_ 46
#define MCAST_LEAVE_SOURCE_GROUP_ 47

enum mcast_op { JOIN, LEAVE, JOIN_SOURCE, LEAVE_SOURCE, BLOCK, UNBLOCK };

bool sock_mcast_option(dword_t level, dword_t option) {
    if (level == IPPROTO_IP)
        return option == IP_ADD_MEMBERSHIP_ || option == IP_DROP_MEMBERSHIP_ ||
            (option >= IP_UNBLOCK_SOURCE_ && option <= IP_DROP_SOURCE_MEMBERSHIP_) ||
            (option >= MCAST_JOIN_GROUP_ && option <= MCAST_LEAVE_SOURCE_GROUP_);
    return level == IPPROTO_IPV6 && (option == IPV6_ADD_MEMBERSHIP_ || option == IPV6_DROP_MEMBERSHIP_ ||
        (option >= MCAST_JOIN_GROUP_ && option <= MCAST_LEAVE_SOURCE_GROUP_));
}

static void host_sockaddr(struct sockaddr_storage *out, const struct sock_mcast *m, const uint8_t addr[16]) {
    memset(out, 0, sizeof(*out));
    if (m->v6) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) out;
        in6->sin6_family = AF_INET6;
        memcpy(&in6->sin6_addr, addr, 16);
#if defined(__APPLE__)
        in6->sin6_len = sizeof(*in6);
#endif
    } else {
        struct sockaddr_in *in = (struct sockaddr_in *) out;
        in->sin_family = AF_INET;
        memcpy(&in->sin_addr, addr, 4);
#if defined(__APPLE__)
        in->sin_len = sizeof(*in);
#endif
    }
}

static int host_request(int fd, enum mcast_op op, const struct sock_mcast *m) {
    int level = m->v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    // By index, or for IPv6.
    if (op == JOIN || op == LEAVE) {
        if (m->v6) {
            struct ipv6_mreq mreq = {.ipv6mr_interface = m->ifindex};
            memcpy(&mreq.ipv6mr_multiaddr, m->group, 16);
            return setsockopt(fd, level, op == JOIN ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, &mreq, sizeof(mreq));
        }
        if (m->ifindex != 0) {
            struct group_req req = {.gr_interface = m->ifindex};
            host_sockaddr(&req.gr_group, m, m->group);
            return setsockopt(fd, level, op == JOIN ? MCAST_JOIN_GROUP : MCAST_LEAVE_GROUP, &req, sizeof(req));
        }
        struct ip_mreq mreq = {.imr_interface.s_addr = m->ifaddr};
        memcpy(&mreq.imr_multiaddr, m->group, 4);
        return setsockopt(fd, level, op == JOIN ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
    }
    if (!m->v6 && m->ifindex == 0) {
        struct ip_mreq_source req = {.imr_interface.s_addr = m->ifaddr};
        memcpy(&req.imr_multiaddr, m->group, 4);
        memcpy(&req.imr_sourceaddr, m->source, 4);
        int option = op == JOIN_SOURCE ? IP_ADD_SOURCE_MEMBERSHIP : op == LEAVE_SOURCE ? IP_DROP_SOURCE_MEMBERSHIP :
            op == BLOCK ? IP_BLOCK_SOURCE : IP_UNBLOCK_SOURCE;
        return setsockopt(fd, level, option, &req, sizeof(req));
    }
    struct group_source_req req = {.gsr_interface = m->ifindex};
    host_sockaddr(&req.gsr_group, m, m->group);
    host_sockaddr(&req.gsr_source, m, m->source);
    int option = op == JOIN_SOURCE ? MCAST_JOIN_SOURCE_GROUP : op == LEAVE_SOURCE ? MCAST_LEAVE_SOURCE_GROUP :
        op == BLOCK ? MCAST_BLOCK_SOURCE : MCAST_UNBLOCK_SOURCE;
    return setsockopt(fd, level, option, &req, sizeof(req));
}

static bool same_group(const struct sock_mcast *a, const struct sock_mcast *b) {
    return a->v6 == b->v6 && a->ifindex == b->ifindex && a->ifaddr == b->ifaddr && memcmp(a->group, b->group, 16) == 0;
}

// What the host has agreed to, written down.
static void keep(struct fd *sock, enum mcast_op op, struct sock_mcast m) {
    m.kind = op == JOIN || op == LEAVE ? SOCK_MCAST_ANY :
        op == JOIN_SOURCE || op == LEAVE_SOURCE ? SOCK_MCAST_SOURCE : SOCK_MCAST_BLOCKED;
    lock(&sock->lock, 0);
    struct sock_mcast *all = sock->socket.mcast;
    unsigned count = sock->socket.mcast_count;
    if (op == JOIN || op == JOIN_SOURCE || op == BLOCK) {
        // (Past the limit it is a member all the same, and a restore loses it.)
        if (all == NULL)
            all = sock->socket.mcast = calloc(SOCK_MCAST_MAX, sizeof(*all));
        if (all != NULL && count < SOCK_MCAST_MAX)
            all[sock->socket.mcast_count++] = m;
    } else {
        unsigned left = 0;
        for (unsigned i = 0; i < count; i++) {
            bool gone = same_group(&all[i], &m) &&
                (op == LEAVE || (all[i].kind == m.kind && memcmp(all[i].source, m.source, 16) == 0));
            if (!gone)
                all[left++] = all[i];
        }
        sock->socket.mcast_count = left;
    }
    unlock(&sock->lock);
}

// A guest's struct sockaddr_storage, of the family the option's level has.
static bool guest_addr(const char *from, bool v6, uint8_t out[16]) {
    uint16_t family;
    memcpy(&family, from, sizeof(family));
    if (family != (v6 ? AF_INET6_ : AF_INET_))
        return false;
    memcpy(out, from + (v6 ? 8 : 4), v6 ? 16 : 4);
    return true;
}

int sock_mcast_set(struct fd *sock, dword_t level, dword_t option, const char *value, dword_t len) {
    struct sock_mcast m = {.v6 = level == IPPROTO_IPV6};
    enum mcast_op op;
    bool plain = option < MCAST_JOIN_GROUP_;
    if (plain && m.v6) {
        // struct ipv6_mreq is one on every side.
        op = option == IPV6_ADD_MEMBERSHIP_ ? JOIN : LEAVE;
        if (len < 20)
            return _EINVAL;
        memcpy(m.group, value, 16);
        memcpy(&m.ifindex, value + 16, 4);
    } else if (option == IP_ADD_MEMBERSHIP_ || option == IP_DROP_MEMBERSHIP_) {
        // struct ip_mreq, or ip_mreqn with the interface's index as well.
        op = option == IP_ADD_MEMBERSHIP_ ? JOIN : LEAVE;
        if (len < 8)
            return _EINVAL;
        memcpy(m.group, value, 4);
        memcpy(&m.ifaddr, value + 4, 4);
        if (len >= 12)
            memcpy(&m.ifindex, value + 8, 4);
    } else if (plain) {
        // struct ip_mreq_source: the group, an address of ours, the source.
        op = option == IP_ADD_SOURCE_MEMBERSHIP_ ? JOIN_SOURCE : option == IP_DROP_SOURCE_MEMBERSHIP_ ? LEAVE_SOURCE :
            option == IP_BLOCK_SOURCE_ ? BLOCK : UNBLOCK;
        if (len != 12)
            return _EINVAL;
        memcpy(m.group, value, 4);
        memcpy(&m.ifaddr, value + 4, 4);
        memcpy(m.source, value + 8, 4);
    } else {
        // struct group_req and group_source_req: an index, then one or two
        // struct sockaddr_storage, which start where a long would.
        static const enum mcast_op ops[] = {JOIN, BLOCK, UNBLOCK, LEAVE, JOIN_SOURCE, LEAVE_SOURCE};
        op = ops[option - MCAST_JOIN_GROUP_];
        dword_t at = task_is_64bit(current) ? 8 : 4, one = 128;
        bool sourced = op != JOIN && op != LEAVE;
        if (len < at + one * (sourced ? 2 : 1))
            return _EINVAL;
        memcpy(&m.ifindex, value, 4);
        if (!guest_addr(value + at, m.v6, m.group))
            return sourced ? _EADDRNOTAVAIL : _EINVAL;
        if (sourced && !guest_addr(value + at + one, m.v6, m.source))
            return _EADDRNOTAVAIL;
    }
    if (m.ifindex != 0)
        m.ifaddr = 0;
    if (plain && (op == JOIN || op == LEAVE) && sock->socket.type == SOCK_STREAM_)
        return _EPROTO;
    char name[IF_NAMESIZE];
    if (op != LEAVE && m.ifindex != 0 && if_indextoname(m.ifindex, name) == NULL)
        return _ENODEV;
    if (host_request(sock->real_fd, op, &m) < 0)
        return errno_map();
    keep(sock, op, m);
    return 0;
}

unsigned sock_mcast_list(struct fd *sock, struct sock_mcast out[SOCK_MCAST_MAX]) {
    lock(&sock->lock, 0);
    unsigned count = sock->socket.mcast_count;
    if (count != 0)
        memcpy(out, sock->socket.mcast, count * sizeof(out[0]));
    unlock(&sock->lock);
    return count;
}

// A restored socket joins what the saved one was in. An interface may have
// another number by now, or be gone: then on the one the host picks.
void sock_mcast_restore(struct fd *sock, const struct sock_mcast *all, unsigned count) {
    for (unsigned i = 0; i < count && i < SOCK_MCAST_MAX; i++) {
        struct sock_mcast m = all[i];
        enum mcast_op op = m.kind == SOCK_MCAST_ANY ? JOIN : m.kind == SOCK_MCAST_SOURCE ? JOIN_SOURCE : BLOCK;
        if (host_request(sock->real_fd, op, &m) < 0) {
            m.ifindex = m.ifaddr = 0;
            if (host_request(sock->real_fd, op, &m) < 0)
                continue;
        }
        keep(sock, op, m);
    }
}

void sock_mcast_free(struct fd *sock) {
    free(sock->socket.mcast);
    sock->socket.mcast = NULL;
    sock->socket.mcast_count = 0;
}
