#include "fs/sock/sock_internal.h"
#include "fs/sock/net_emul_far.h"

// Multicast groups: joining, leaving, and the sources a member takes or
// refuses. Linux has three sets of options for it, and all of them come down to
// one request here (struct sock_mcast): the plain ones, IPv4's with a source,
// and the MCAST_ ones, which name the interface by its index and take an
// address of either family. Go's x/net joins with the last, and they were
// refused, so nothing written in Go heard mDNS or found its peers.
//
// What a socket has joined is kept, because the host does not tell and a
// restored socket is a new one: it has to join again (fs/sock/ckpt.c).
//
// On a link of our own -- any in a private network, and a bridge, a veth or a tun of
// the machine's (fs/net_vif.h) -- the host has nothing to do with it. Who is in which
// group there is written down here, and asked when a datagram for one comes
// (datagram_give in fs/net_stack.c): is anybody in it on that link, and does this
// socket take it? Linux asks the same two questions, so a socket that has joined
// nothing hears what its namespace hears, unless IP_MULTICAST_ALL is off.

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

// ---- groups on our own links

#define IP_MULTICAST_ALL_ 49
#define IPV6_MULTICAST_ALL_ 29
#define GROUPS_MAX 20       // net.ipv4.igmp_max_memberships

// Of every socket's list of groups, and of the table below. Nothing is locked under it.
static lock_t mcast_lock = LOCK_INITIALIZER;

struct member {
    struct list links;
    const struct net_namespace *ns;     // compared, never followed
    struct net_mcast_group of;
};
static struct list members = LIST_INITIALIZER(members);

bool net_is_group(bool v6, const uint8_t *addr) {
    return v6 ? addr[0] == 0xff : (addr[0] & 0xf0) == 224;
}

static struct member *member_find_locked(const struct net_namespace *ns, bool v6, int ifindex, const uint8_t *group) {
    struct member *m;
    list_for_each_entry(&members, m, links)
        if (m->ns == ns && m->of.v6 == v6 && m->of.ifindex == ifindex && memcmp(m->of.group, group, v6 ? 16 : 4) == 0)
            return m;
    return NULL;
}

// One socket more in a group, or one less. False for no memory.
static bool member_count_locked(const struct net_namespace *ns, const struct sock_mcast *in, int by) {
    struct member *m = member_find_locked(ns, in->v6 != 0, (int) in->ifindex, in->group);
    if (m == NULL) {
        if (by < 0)
            return true;
        m = calloc(1, sizeof(*m));
        if (m == NULL)
            return false;
        m->ns = ns;
        m->of = (struct net_mcast_group) {.v6 = in->v6 != 0, .ifindex = (int) in->ifindex};
        memcpy(m->of.group, in->group, 16);
        list_add(&members, &m->links);
    }
    m->of.users += by;
    if (m->of.users <= 0) {
        list_remove(&m->links);
        free(m);
    }
    return true;
}

bool net_mcast_heard(const struct net_namespace *ns, bool v6, int ifindex, const uint8_t *group) {
    // Everybody is in the one that is for everybody.
    static const uint8_t all4[4] = {224, 0, 0, 1}, all6[16] = {0xff, 0x02, [15] = 1};
    if (memcmp(group, v6 ? all6 : all4, v6 ? 16 : 4) == 0)
        return true;
    lock(&mcast_lock, 0);
    const bool heard = member_find_locked(ns, v6, ifindex, group) != NULL;
    unlock(&mcast_lock);
    return heard;
}

int net_mcast_list(const struct net_namespace *ns, bool v6, struct net_mcast_group *out, int most) {
    struct member *m;
    int n = 0;
    lock(&mcast_lock, 0);
    list_for_each_entry(&members, m, links)
        if (m->ns == ns && m->of.v6 == v6 && n < most)
            out[n++] = m->of;
    unlock(&mcast_lock);
    return n;
}

bool sock_mcast_takes(struct fd *sock, bool v6, int ifindex, const uint8_t *group, const uint8_t *from) {
    int64_t all = 1;
    (void) sockopt_kept_value(sock, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MULTICAST_ALL_ : IP_MULTICAST_ALL_, &all);
    const size_t size = v6 ? 16 : 4;
    bool in = false, some = false, named = false;
    lock(&mcast_lock, 0);
    for (unsigned i = 0; i < sock->socket.mcast_count; i++) {
        const struct sock_mcast *m = &sock->socket.mcast[i];
        if (!(m->kind & SOCK_MCAST_OURS) || (m->v6 != 0) != v6 || (int) m->ifindex != ifindex || memcmp(m->group, group, size) != 0)
            continue;
        const uint32_t kind = m->kind & ~SOCK_MCAST_OURS;
        in |= kind == SOCK_MCAST_ANY;
        some |= kind == SOCK_MCAST_SOURCE;
        named |= kind != SOCK_MCAST_ANY && memcmp(m->source, from, size) == 0;
    }
    unlock(&mcast_lock);
    return in ? !named : some ? named : all != 0;
}

int sock_mcast_link(struct fd *sock, bool v6) {
    int64_t kept = 0;
    if (!v6)
        return sock->socket.mcast_if;
    (void) sockopt_kept_value(sock, IPPROTO_IPV6, IPV6_MULTICAST_IF_, &kept);
    return (int) kept;
}

// A link of our own by its index or an address of it: that index, or 0.
static int our_link(struct net_namespace *ns, uint32_t ifindex, uint32_t ifaddr) {
    uint8_t addr[16] = {0};
    memcpy(addr, &ifaddr, 4);
    if (ifindex != 0)
        return (ns != NULL && ifindex == NET_NS_LO_INDEX) || net_vif_get(ns, (int) ifindex, NULL, NULL) == 0 ? (int) ifindex : 0;
    if (ifaddr == 0)
        return 0;
    return ns != NULL && addr[0] == 127 ? NET_NS_LO_INDEX : net_vif_local_index(ns, false, addr);
}

int sock_mcast_set_link(struct fd *sock, uint32_t ifindex, uint32_t ifaddr) {
    sock->socket.mcast_if = our_link(sock->socket.net_ns, ifindex, ifaddr);
    return sock->socket.mcast_if != 0 || (ifindex == 0 && ifaddr == 0) ? 0 : _EADDRNOTAVAIL;
}

bool sock_mcast_loops(struct fd *sock, bool v6) {
    int64_t kept = 1;
    if (sockopt_kept_value(sock, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MULTICAST_LOOP_ : IP_MULTICAST_LOOP_, &kept) || sock->socket.net_emul)
        return kept != 0;
    unsigned char one = 1;
    unsigned int six = 1;
    socklen_t len = v6 ? sizeof(six) : sizeof(one);
    (void) getsockopt(sock->real_fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MULTICAST_LOOP : IP_MULTICAST_LOOP,
            v6 ? (void *) &six : (void *) &one, &len);
    return v6 ? six != 0 : one != 0;
}

uint8_t sock_mcast_ttl(struct fd *sock, bool v6) {
    int64_t kept = 1;
    if (sockopt_kept_value(sock, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MULTICAST_HOPS_ : IP_MULTICAST_TTL_, &kept) || sock->socket.net_emul)
        return (uint8_t) kept;
    unsigned char one = 1;
    int six = 1;
    socklen_t len = v6 ? sizeof(six) : sizeof(one);
    (void) getsockopt(sock->real_fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MULTICAST_HOPS : IP_MULTICAST_TTL,
            v6 ? (void *) &six : (void *) &one, &len);
    return v6 ? (uint8_t) six : one;
}

static void drop_locked(struct fd *sock, unsigned i) {
    struct sock_mcast *all = sock->socket.mcast;
    memmove(&all[i], &all[i + 1], (--sock->socket.mcast_count - i) * sizeof(*all));
}

// Linux's ip_mc_join_group, ip_mc_leave_group and ip_mc_source, and IPv6's, which say
// the same.
static int our_request_locked(struct fd *sock, enum mcast_op op, const struct sock_mcast *m) {
    const struct net_namespace *ns = sock->socket.net_ns;
    const size_t size = m->v6 ? 16 : 4;
    struct sock_mcast *all = sock->socket.mcast;
    int member = -1, other = -1, same = -1, groups = 0;
    for (unsigned i = 0; i < sock->socket.mcast_count; i++) {
        const uint32_t kind = all[i].kind & ~SOCK_MCAST_OURS;
        groups += kind == SOCK_MCAST_ANY && !all[i].v6;
        if (!(all[i].kind & SOCK_MCAST_OURS) || all[i].v6 != m->v6 || (m->ifindex != 0 && all[i].ifindex != m->ifindex) ||
                memcmp(all[i].group, m->group, size) != 0)
            continue;
        if (kind == SOCK_MCAST_ANY)
            member = (int) i;
        else if (memcmp(all[i].source, m->source, size) == 0)
            same = (int) i;
        else
            other = (int) i;
    }
    // One that takes some sources is in the group by them, and one that takes any
    // has an entry for that, and one for each that it refuses.
    const bool in = member >= 0 || same >= 0 || other >= 0;
    uint32_t kind = SOCK_MCAST_ANY;
    switch (op) {
        case JOIN:
            if (in)
                return _EADDRINUSE;
            if (!m->v6 && groups >= GROUPS_MAX)
                return _ENOBUFS;
            break;
        case LEAVE: {
            if (!in)
                return _EADDRNOTAVAIL;
            const struct sock_mcast left = all[member >= 0 ? member : same >= 0 ? same : other];
            for (unsigned i = sock->socket.mcast_count; i-- > 0; )
                if ((all[i].kind & SOCK_MCAST_OURS) && all[i].v6 == left.v6 && all[i].ifindex == left.ifindex && memcmp(all[i].group, left.group, size) == 0)
                    drop_locked(sock, i);
            (void) member_count_locked(ns, &left, -1);
            return 0;
        }
        case JOIN_SOURCE:
            kind = SOCK_MCAST_SOURCE;
            if (member >= 0 && (same >= 0 || other >= 0))
                return _EINVAL;
            if (same >= 0)
                return _EADDRNOTAVAIL;
            if (member >= 0) {
                // (It took any, and refused none: this one alone from now on.)
                all[member].kind = SOCK_MCAST_SOURCE | SOCK_MCAST_OURS;
                memcpy(all[member].source, m->source, 16);
                return 0;
            }
            break;
        case BLOCK:
            kind = SOCK_MCAST_BLOCKED;
            if (member < 0)
                return _EINVAL;
            if (same >= 0)
                return _EADDRNOTAVAIL;
            break;
        case LEAVE_SOURCE:
        case UNBLOCK:
            if (!in || (op == UNBLOCK) != (member >= 0))
                return _EINVAL;
            if (same < 0)
                return _EADDRNOTAVAIL;
            drop_locked(sock, (unsigned) same);
            if (op == LEAVE_SOURCE && other < 0)
                (void) member_count_locked(ns, m, -1);
            return 0;
    }
    if (all == NULL)
        all = sock->socket.mcast = calloc(SOCK_MCAST_MAX, sizeof(*all));
    if (all == NULL || sock->socket.mcast_count == SOCK_MCAST_MAX || (!in && !member_count_locked(ns, m, 1)))
        return _ENOBUFS;
    all[sock->socket.mcast_count] = *m;
    all[sock->socket.mcast_count++].kind = kind | SOCK_MCAST_OURS;
    return 0;
}

static int our_request(struct fd *sock, enum mcast_op op, struct sock_mcast m) {
    struct net_namespace *ns = sock->socket.net_ns;
    const bool v6 = m.v6 != 0, named = m.ifindex != 0 || m.ifaddr != 0;
    if (!net_is_group(v6, m.group))
        return op == LEAVE && !v6 ? _EADDRNOTAVAIL : _EINVAL;
    int link = our_link(ns, m.ifindex, m.ifaddr);
    // By no link: by the one that is the way there. (To leave, IPv6 takes any it is in by.)
    if (!named && !(v6 && op == LEAVE)) {
        struct net_vif_way way;
        link = net_vif_way(ns, v6, m.group, NULL, &way) == 0 && way.oif != 0 ? way.oif : v6 ? net_vif_first(ns) : 0;
    }
    if (link == 0 && (named || !(v6 && op == LEAVE)))
        return op == LEAVE && (v6 || named) ? _EADDRNOTAVAIL : _ENODEV;
    m.ifindex = (uint32_t) link;
    m.ifaddr = 0;
    lock(&mcast_lock, 0);
    const int err = our_request_locked(sock, op, &m);
    unlock(&mcast_lock);
    return err;
}

// Is it about a link of our own? Every one in a private network is.
static bool is_ours(const struct fd *sock, const struct sock_mcast *m) {
    return sock->socket.net_ns != NULL || our_link(NULL, m->ifindex, m->ifaddr) != 0;
}

static bool same_group(const struct sock_mcast *a, const struct sock_mcast *b) {
    return a->v6 == b->v6 && a->ifindex == b->ifindex && a->ifaddr == b->ifaddr && memcmp(a->group, b->group, 16) == 0;
}

// The host is asked, except for a TCP socket, which it refuses. Linux takes one for a
// member that never hears anything.
static int host_agrees(struct fd *sock, enum mcast_op op, const struct sock_mcast *m) {
    if (sock->socket.type != SOCK_STREAM_)
        return host_request(sock->real_fd, op, m) < 0 ? errno_map() : 0;
    const bool any = op == JOIN || op == LEAVE;
    bool in = false;
    lock(&mcast_lock, 0);
    for (unsigned i = 0; i < sock->socket.mcast_count && !in; i++)
        in = same_group(&sock->socket.mcast[i], m) && (any || memcmp(sock->socket.mcast[i].source, m->source, 16) == 0);
    unlock(&mcast_lock);
    if (op == JOIN)
        return in ? _EADDRINUSE : 0;
    return in || op == JOIN_SOURCE || op == BLOCK ? 0 : _EADDRNOTAVAIL;
}

// What the host has agreed to, written down.
static void keep(struct fd *sock, enum mcast_op op, struct sock_mcast m) {
    m.kind = op == JOIN || op == LEAVE ? SOCK_MCAST_ANY :
        op == JOIN_SOURCE || op == LEAVE_SOURCE ? SOCK_MCAST_SOURCE : SOCK_MCAST_BLOCKED;
    lock(&mcast_lock, 0);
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
    unlock(&mcast_lock);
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
    if (is_ours(sock, &m))
        return our_request(sock, op, m);
    if (op != LEAVE && m.ifindex != 0 && !net_main_has_index(m.ifindex))
        return _ENODEV;
    const int err = host_agrees(sock, op, &m);
    if (err == 0)
        keep(sock, op, m);
    return err;
}

unsigned sock_mcast_list(struct fd *sock, struct sock_mcast out[SOCK_MCAST_MAX]) {
    lock(&mcast_lock, 0);
    unsigned count = sock->socket.mcast_count;
    if (count != 0)
        memcpy(out, sock->socket.mcast, count * sizeof(out[0]));
    unlock(&mcast_lock);
    return count;
}

// A restored socket joins what the saved one was in. An interface may have
// another number by now, or be gone: then on the one the host picks.
void sock_mcast_restore(struct fd *sock, const struct sock_mcast *all, unsigned count) {
    for (unsigned i = 0; i < count && i < SOCK_MCAST_MAX; i++) {
        struct sock_mcast m = all[i];
        // (A socket is not heard of before its groups are all there again: a source
        // before the group is no order that our_request would take.)
        if (m.kind & SOCK_MCAST_OURS) {
            lock(&mcast_lock, 0);
            bool in = false;
            for (unsigned j = 0; j < sock->socket.mcast_count && !in; j++)
                in = (sock->socket.mcast[j].kind & SOCK_MCAST_OURS) && same_group(&sock->socket.mcast[j], &m);
            if (sock->socket.mcast == NULL)
                sock->socket.mcast = calloc(SOCK_MCAST_MAX, sizeof(m));
            if (sock->socket.mcast != NULL && sock->socket.mcast_count < SOCK_MCAST_MAX &&
                    (in || member_count_locked(sock->socket.net_ns, &m, 1)))
                sock->socket.mcast[sock->socket.mcast_count++] = m;
            unlock(&mcast_lock);
            continue;
        }
        enum mcast_op op = m.kind == SOCK_MCAST_ANY ? JOIN : m.kind == SOCK_MCAST_SOURCE ? JOIN_SOURCE : BLOCK;
        if (host_agrees(sock, op, &m) < 0) {
            m.ifindex = m.ifaddr = 0;
            if (host_agrees(sock, op, &m) < 0)
                continue;
        }
        keep(sock, op, m);
    }
}

void sock_mcast_free(struct fd *sock) {
    lock(&mcast_lock, 0);
    while (sock->socket.mcast_count != 0) {
        const struct sock_mcast m = sock->socket.mcast[--sock->socket.mcast_count];
        bool still = !(m.kind & SOCK_MCAST_OURS);
        for (unsigned i = 0; i < sock->socket.mcast_count && !still; i++)
            still = (sock->socket.mcast[i].kind & SOCK_MCAST_OURS) && same_group(&sock->socket.mcast[i], &m);
        if (!still)
            (void) member_count_locked(sock->socket.net_ns, &m, -1);
    }
    free(sock->socket.mcast);
    sock->socket.mcast = NULL;
    unlock(&mcast_lock);
}
