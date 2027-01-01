#include "fs/sock/sock_internal.h"

// ---- Ping sockets on the machine's network ----------------------------------
//
// socket(AF_INET or AF_INET6, SOCK_DGRAM, IPPROTO_ICMP or ICMPV6). Linux and
// Darwin both have them, and they are not the same thing. Linux's sends echo
// requests alone, puts an id of its own in each (the socket's port, as
// getsockname tells it) with the checksum, and hears the replies that have
// that id. Darwin's carries what it is given as it is, and hears every ICMP
// message the machine receives: another program's replies, and a loopback's
// requests. So here is what makes one of the other. A private network
// namespace's are not the host's at all (net_emul_icmp_send).

bool sock_is_icmp(const struct fd *sock) {
    return (sock->socket.domain == AF_INET_ && sock->socket.protocol == IPPROTO_ICMP) ||
        (sock->socket.domain == AF_INET6_ && sock->socket.protocol == IPPROTO_ICMPV6);
}

ssize_t sock_icmp_past_peer(struct fd *sock, const struct msghdr *msg, int flags) {
#if defined(__APPLE__)
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    const bool v6 = sock->socket.domain == AF_INET6_;
    if (getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) < 0)
        return -1;
    const struct sockaddr *to = msg->msg_name;
    struct msghdr plain = *msg;
    plain.msg_name = NULL;
    plain.msg_namelen = 0;
    if (to->sa_family == peer.ss_family && (v6 ?
                memcmp(&((const struct sockaddr_in6 *) to)->sin6_addr, &((struct sockaddr_in6 *) &peer)->sin6_addr, 16) == 0 :
                ((const struct sockaddr_in *) to)->sin_addr.s_addr == ((struct sockaddr_in *) &peer)->sin_addr.s_addr))
        return sendmsg(sock->real_fd, &plain, flags);
    // (Its answer is nothing that this one would hear, which hears its peer.)
    const int other = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    if (other < 0)
        return -1;
    const int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP, option = v6 ? IPV6_UNICAST_HOPS : IP_TTL;
    int ttl;
    len = sizeof(ttl);
    if (getsockopt(sock->real_fd, level, option, &ttl, &len) == 0)
        (void) setsockopt(other, level, option, &ttl, len);
    const ssize_t res = sendmsg(other, msg, flags);
    const int err = errno;
    close(other);
    errno = err;
    return res;
#else
    return sendmsg(sock->real_fd, msg, flags);
#endif
}

// Does the filter that SO_ATTACH_FILTER put on it let the next message in?
static bool icmp_filter_takes(struct fd *sock) {
    if (!sock_is_filtered(sock))
        return dgram_filter_takes(sock, NULL);
    struct sockaddr_storage from;
    socklen_t len = sizeof(from);
    char byte;
    struct net_stack_ends came;
    memset(&from, 0, sizeof(from));
    memset(&came, 0, sizeof(came));
    (void) recvfrom(sock->real_fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT, (struct sockaddr *) &from, &len);
    came.v6 = net_emul_addr_bytes(&from, came.src);
    came.oif = NET_NS_LO_INDEX;
    return dgram_filter_takes(sock, &came);
}

// Is there a message for a raw ICMP socket that passes its filters? Those that
// do not are taken out. As sock_ping_heard.
static int raw_heard(struct fd *sock) {
    while (true) {
        uint8_t head[8];
        ssize_t n = recv(sock->real_fd, head, sizeof(head), MSG_PEEK | MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return errno == EAGAIN ? 0 : -1;
        const bool unwanted = n > 0 && sock->socket.icmp6_filter_valid &&
            (sock->socket.icmp6_filter[head[0] >> 5] & (1u << (head[0] & 31))) != 0;
        if (!unwanted && !(n == sizeof(head) && head[0] == 128 && net_main_icmp_is_own(sock, head)) && icmp_filter_takes(sock))
            return 1;
        (void) recv(sock->real_fd, head, sizeof(head), MSG_DONTWAIT);
    }
}

// One looks at a time, and has what it saw: another may not take it first, and leave
// one that has not been looked at.
void sock_hearing(const struct fd *sock, bool begin) {
    static pthread_mutex_t turns[16] = {
        [0 ... 15] = PTHREAD_MUTEX_INITIALIZER,
    };
    pthread_mutex_t *turn = &turns[((uintptr_t) sock >> 6) % 16];
    if (begin)
        pthread_mutex_lock(turn);
    else
        pthread_mutex_unlock(turn);
}

#if !defined(__APPLE__)

bool sock_is_host_ping(const struct fd *UNUSED(sock)) {
    return false;
}

bool sock_hears_some(struct fd *sock) {
    if (net_main_asks(sock) || sock_hears_filtered(sock))
        return true;
    return sock->socket.type == SOCK_RAW_ && sock->socket.icmp6_filter_valid && !sock->socket.net_emul && sock_is_icmp(sock);
}

int sock_ping_named(struct fd *UNUSED(sock), uint16_t UNUSED(id)) {
    return 0;
}

int sock_ping_request(struct fd *UNUSED(sock), const struct iovec *UNUSED(iov), size_t UNUSED(count)) {
    return 0;
}

int sock_ping_heard(struct fd *sock) {
    if (sock_is_udp(sock))
        return net_main_heard(sock);
    return raw_heard(sock);
}

#else

bool sock_is_host_ping(const struct fd *sock) {
    return sock->socket.type == SOCK_DGRAM_ && sock->real_fd >= 0 && !sock->socket.net_emul && sock_is_icmp(sock);
}

bool sock_hears_some(struct fd *sock) {
    if (sock_is_host_ping(sock) || net_main_asks(sock) || sock_hears_filtered(sock))
        return true;
    return sock->socket.type == SOCK_RAW_ && sock->socket.domain == AF_INET6_ && sock->real_fd >= 0 &&
        !sock->socket.net_emul && sock_is_icmp(sock) &&
        (sock->socket.icmp6_filter_valid || net_main_icmp_is_own(sock, NULL));
}

int sock_ping_named(struct fd *sock, uint16_t id) {
    // Started anywhere, for the other programs on the machine that ping.
    static _Atomic uint32_t next;
    if (atomic_load(&next) == 0) {
        uint32_t none = 0;
        atomic_compare_exchange_strong(&next, &none, arc4random() | 1);
    }
    if (sock->socket.ping_id != 0)
        return _EINVAL;
    while (id == 0)
        id = htons((uint16_t) atomic_fetch_add(&next, 1));
    uint16_t none = 0;
    atomic_compare_exchange_strong(&sock->socket.ping_id, &none, id);
    return 0;
}

// The first bytes of what an iovec array holds, out of it or into it.
static void iov_front(const struct iovec *iov, size_t count, uint8_t *bytes, size_t len, bool into) {
    for (size_t i = 0; i < count && len > 0; i++) {
        size_t n = iov[i].iov_len < len ? iov[i].iov_len : len;
        if (into)
            memcpy(iov[i].iov_base, bytes, n);
        else
            memcpy(bytes, iov[i].iov_base, n);
        bytes += n;
        len -= n;
    }
}

int sock_ping_request(struct fd *sock, const struct iovec *iov, size_t count) {
    if (sock->socket.ping_id == 0)
        (void) sock_ping_named(sock, 0);
    size_t len = 0;
    for (size_t i = 0; i < count; i++)
        len += iov[i].iov_len;
    if (len > UINT16_MAX)
        return _EMSGSIZE;
    uint8_t head[8];
    if (len < sizeof(head))
        return _EINVAL;
    const bool v6 = sock->socket.domain == AF_INET6_;
    iov_front(iov, count, head, sizeof(head), false);
    if (head[0] != (v6 ? 128 : 8) || head[1] != 0)
        return _EINVAL;
    const uint16_t id = sock->socket.ping_id;
    memcpy(head + 4, &id, 2);
    head[2] = head[3] = 0;
    iov_front(iov, count, head, sizeof(head), true);
    if (v6)
        return 0;       // the host has the addresses its checksum is over
    uint32_t sum = 0;
    size_t at = 0;
    for (size_t i = 0; i < count; i++)
        for (size_t j = 0; j < iov[i].iov_len; j++, at++) {
            sum += (uint32_t) ((const uint8_t *) iov[i].iov_base)[j] << (at & 1 ? 0 : 8);
            sum = (sum & 0xffff) + (sum >> 16);
        }
    head[2] = (uint8_t) (~sum >> 8);
    head[3] = (uint8_t) ~sum;
    iov_front(iov, count, head, sizeof(head), true);
    return 0;
}

int sock_ping_heard(struct fd *sock) {
    if (sock_is_udp(sock))
        return net_main_heard(sock);
    if (sock->socket.type == SOCK_RAW_)
        return raw_heard(sock);
    const uint8_t reply = sock->socket.domain == AF_INET6_ ? 129 : 0;
    while (true) {
        uint8_t head[8];
        ssize_t n = recv(sock->real_fd, head, sizeof(head), MSG_PEEK | MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return errno == EAGAIN ? 0 : -1;
        uint16_t id;
        memcpy(&id, head + 4, 2);
        if (n == sizeof(head) && head[0] == reply && head[1] == 0 && id != 0 && id == sock->socket.ping_id && icmp_filter_takes(sock))
            return 1;
        (void) recv(sock->real_fd, head, sizeof(head), MSG_DONTWAIT);
    }
}

#endif
