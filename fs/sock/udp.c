// What a send on an internet datagram socket does besides handing over one
// datagram: the control messages that say how this one goes (its source address
// and interface, hop limit and traffic class), UDP_SEGMENT, which cuts what one
// call hands over into datagrams of a size, and UDP_CORK and MSG_MORE, which
// make one datagram of several calls.
//
// Darwin has the first, spelled its own way, and neither of the others.
// Measured on Linux 6.18 (tests/manual/udp_send.c).
#if defined(__APPLE__)
#define __APPLE_USE_RFC_3542
#endif
#include "fs/sock/sock_internal.h"
#include "fs/sock/filter.h"
#include "fs/net_packet.h"
#include "fs/net_stack.h"

// The most datagrams UDP_SEGMENT makes of one call, and the most a datagram
// holds after its headers.
#define UDP_SEGMENTS_MAX 128
#define UDP4_PAYLOAD_MAX 65507
#define UDP6_PAYLOAD_MAX 65527
// The host's send buffer is the largest datagram a send takes there, and
// Darwin's is 9 KiB: `net.inet.udp.maxdgram`.
#define UDP_HOST_SNDBUF 131072
#define SOCK_LINUX_BUF_DEFAULT 212992

enum { UDP_CORK_ = 1, UDP_NO_CHECK6_TX_ = 101, UDP_SEGMENT_ = 103 };
enum { SO_PRIORITY_CMSG_ = 12, SO_MARK_CMSG_ = 36, TIMESTAMPING_OLD_ = 37, TIMESTAMPING_NEW_ = 65,
    IP_PROTOCOL_ = 52, IPV6_FLOWINFO_ = 11, IPV6_PKTINFO_ = 50 };

// Datagrams held back, with where they go and how: the first call says.
struct udp_cork {
    size_t len;
    uint_t name_len;
    struct sockaddr_max_ name;
    struct inet_send_ctl ctl;
    char data[UDP6_PAYLOAD_MAX];
};
static lock_t udp_cork_lock = LOCK_INITIALIZER;

static bool sock_is_inet_dgram(const struct fd *sock) {
    return (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
        sock->socket.type != SOCK_STREAM_;
}
bool sock_is_udp(const struct fd *sock) {
    return sock_is_inet_dgram(sock) && sock->socket.type == SOCK_DGRAM_ &&
        (sock->socket.protocol == 0 || sock->socket.protocol == IPPROTO_UDP);
}

int udp_host_sndbuf(int asked) {
    return asked > UDP_HOST_SNDBUF ? asked : UDP_HOST_SNDBUF;
}

void udp_host_buffers_init(struct fd *sock) {
    if (!sock_is_udp(sock) || sock->real_fd < 0)
        return;
#if defined(__APPLE__)
    int size = 0;
    socklen_t len = sizeof(size);
    if (getsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &size, &len) < 0 || size < UDP_HOST_SNDBUF) {
        size = UDP_HOST_SNDBUF;
        (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    }
#endif
    sock->socket.so_sndbuf = sock->socket.so_rcvbuf = SOCK_LINUX_BUF_DEFAULT;
    sock->socket.so_sndbuf_set = sock->socket.so_rcvbuf_set = true;
}

// Is the address one of this machine's? Asked of each datagram a server sends
// with the address it was asked at, so the last few that were are remembered
// for a second.
static bool address_is_ours(int family, const void *address) {
    size_t size = family == AF_INET ? 4 : 16;
    if (family == AF_INET && *(const byte_t *) address == 127)
        return true;
    if (net_vif_main()) {
        uint8_t bytes[16] = {0};
        memcpy(bytes, address, size);
        if (net_vif_local(NULL, family == AF_INET6, bytes))
            return true;
    }
    static struct {
        byte_t address[16];
        int family;
        time_t until;
    } known[8];
    static unsigned next;
    static lock_t known_lock = LOCK_INITIALIZER;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    bool ours = false;
    lock(&known_lock, 0);
    for (unsigned i = 0; i < sizeof(known) / sizeof(known[0]) && !ours; i++)
        ours = known[i].family == family && known[i].until > now.tv_sec &&
            memcmp(known[i].address, address, size) == 0;
    unlock(&known_lock);
    if (ours)
        return true;

    struct ifaddrs *list;
    if (getifaddrs(&list) != 0)
        return true;
    for (struct ifaddrs *a = list; a != NULL && !ours; a = a->ifa_next) {
        if (a->ifa_addr == NULL || a->ifa_addr->sa_family != family)
            continue;
        if (family == AF_INET) {
            ours = memcmp(&((struct sockaddr_in *) a->ifa_addr)->sin_addr, address, size) == 0;
        } else {
            struct in6_addr have = ((struct sockaddr_in6 *) a->ifa_addr)->sin6_addr;
#if defined(__APPLE__)
            // The interface's number is in a link-local one from the BSDs.
            if (IN6_IS_ADDR_LINKLOCAL(&have))
                have.s6_addr[2] = have.s6_addr[3] = 0;
#endif
            ours = memcmp(&have, address, size) == 0;
        }
    }
    freeifaddrs(list);
    if (ours) {
        lock(&known_lock, 0);
        unsigned at = next++ % (sizeof(known) / sizeof(known[0]));
        memcpy(known[at].address, address, size);
        known[at].family = family;
        known[at].until = now.tv_sec + 1;
        unlock(&known_lock);
    }
    return ours;
}

static void ctl_add(struct inet_send_ctl *ctl, int level, int type, const void *data, size_t len) {
    if (ctl->len + CMSG_SPACE(len) > sizeof(ctl->control))
        return;
    struct cmsghdr header = {.cmsg_level = level, .cmsg_type = type, .cmsg_len = CMSG_LEN(len)};
    memcpy(ctl->control + ctl->len, &header, sizeof(header));
    memcpy(ctl->control + ctl->len + CMSG_LEN(0), data, len);
    ctl->len += CMSG_SPACE(len);
}

// Does this send go out as IPv4, on a socket that may be IPv6's?
static bool goes_as_v4(struct fd *sock, const struct sockaddr_max_ *name) {
    if (sock->socket.domain == AF_INET_)
        return true;
    struct sockaddr_in6 peer = {0};
    if (name != NULL) {
        memcpy(&peer, name, sizeof(peer));
    } else {
        socklen_t len = sizeof(peer);
        if (getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) < 0 || peer.sin6_family != AF_INET6)
            return false;
    }
    return IN6_IS_ADDR_V4MAPPED(&peer.sin6_addr);
}

// Linux's __sock_cmsg_send.
static int ctl_socket_level(struct fd *sock, dword_t type, size_t len) {
    switch (type) {
        case SCM_RIGHTS_:
        case SCM_CREDENTIALS_:
            return 0;
        case SO_MARK_CMSG_:
            if (!current_capable(CAP_NET_RAW_) && !current_capable(CAP_NET_ADMIN_))
                return _EPERM;
            return len == sizeof(dword_t) ? 0 : _EINVAL;
        case SO_PRIORITY_CMSG_:
        case TIMESTAMPING_OLD_:
        case TIMESTAMPING_NEW_:
            return len == sizeof(dword_t) ? 0 : _EINVAL;
        case SO_TXTIME_: {
            int64_t set = 0;
            // (Kept as a get reads it, so clock and flags; there at all if set.)
            return sockopt_kept_value(sock, SOL_SOCKET_, SO_TXTIME_, &set) && len == sizeof(qword_t) ? 0 : _EINVAL;
        }
    }
    return _EINVAL;
}

// Linux's ip_cmsg_send.
static int ctl_v4(struct inet_send_ctl *ctl, bool v6_socket, dword_t type, const byte_t *data, size_t len) {
    int32_t value = 0;
    if (len >= sizeof(value))
        memcpy(&value, data, sizeof(value));
    else if (len == 1)
        value = data[0];
    switch (type) {
        case IP_RETOPTS_:
            return 0;
        case IP_PKTINFO_: {
            // An interface, the address to send from, and one that is not read.
            struct in_pktinfo info;
            if (len != sizeof(info))
                return _EINVAL;
            memcpy(&info, data, sizeof(info));
            if (info.ipi_ifindex != 0 && !net_main_has_index((unsigned) info.ipi_ifindex))
                return _ENODEV;
            if (info.ipi_spec_dst.s_addr != 0 && !address_is_ours(AF_INET, &info.ipi_spec_dst))
                return _ENETUNREACH;
            info.ipi_addr.s_addr = 0;
            if (v6_socket) {
                struct in6_pktinfo info6 = {.ipi6_ifindex = (unsigned) info.ipi_ifindex};
                if (info.ipi_spec_dst.s_addr != 0) {
                    info6.ipi6_addr.s6_addr[10] = info6.ipi6_addr.s6_addr[11] = 0xff;
                    memcpy(&info6.ipi6_addr.s6_addr[12], &info.ipi_spec_dst, 4);
                }
                ctl_add(ctl, IPPROTO_IPV6, IPV6_PKTINFO, &info6, sizeof(info6));
            } else {
                ctl_add(ctl, IPPROTO_IP, IP_PKTINFO, &info, sizeof(info));
            }
            return 0;
        }
        case IP_TTL_:
            if (len != sizeof(value) || value < 1 || value > 255)
                return _EINVAL;
            ctl->ttl = value;
            return 0;
        case IP_TOS_:
            if ((len != sizeof(value) && len != 1) || value < 0 || value > 255)
                return _EINVAL;
            ctl_add(ctl, IPPROTO_IP, IP_TOS, &value, sizeof(value));
            return 0;
        case IP_PROTOCOL_:
            return len == sizeof(value) && value > 0 && value < 256 ? 0 : _EINVAL;
    }
    return _EINVAL;
}

// Linux's ip6_datagram_send_ctl. Extension headers are refused: they would not
// be on what is sent.
static int ctl_v6(struct inet_send_ctl *ctl, bool as_v4, dword_t type, const byte_t *data, size_t len) {
    int32_t value = 0;
    if (len >= sizeof(value))
        memcpy(&value, data, sizeof(value));
    switch (type) {
        case IPV6_PKTINFO_:
        case IPV6_2292PKTINFO_: {
            struct in6_pktinfo info;
            if (len < sizeof(info))
                return _EINVAL;
            memcpy(&info, data, sizeof(info));
            if (info.ipi6_ifindex != 0 && !net_main_has_index(info.ipi6_ifindex))
                return _ENODEV;
            if (IN6_IS_ADDR_V4MAPPED(&info.ipi6_addr) ?
                    !address_is_ours(AF_INET, &info.ipi6_addr.s6_addr[12]) :
                    !IN6_IS_ADDR_UNSPECIFIED(&info.ipi6_addr) && !address_is_ours(AF_INET6, &info.ipi6_addr))
                return _EINVAL;
            ctl_add(ctl, IPPROTO_IPV6, IPV6_PKTINFO, &info, sizeof(info));
            return 0;
        }
        case IPV6_HOPLIMIT_:
        case IPV6_2292HOPLIMIT_:
            if (len != sizeof(value) || value < -1 || value > 255)
                return _EINVAL;
            if (value >= 0 && !as_v4)
                ctl_add(ctl, IPPROTO_IPV6, IPV6_HOPLIMIT, &value, sizeof(value));
            return 0;
        case IPV6_TCLASS_:
            if (len != sizeof(value) || value < -1 || value > 255)
                return _EINVAL;
            value &= 0xff;
            if (!as_v4)
                ctl_add(ctl, IPPROTO_IPV6, IPV6_TCLASS, &value, sizeof(value));
            return 0;
        case IPV6_DONTFRAG_:
            return len == sizeof(value) && (value == 0 || value == 1) ? 0 : _EINVAL;
        case IPV6_FLOWINFO_:
            return len >= sizeof(value) ? 0 : _EINVAL;
    }
    return _EINVAL;
}

int inet_send_ctl_parse(struct fd *sock, enum guest_abi abi, const uint8_t *control, size_t size,
        const struct sockaddr_max_ *name, struct inet_send_ctl *ctl) {
    *ctl = (struct inet_send_ctl) {.segment = -1};
    if (control == NULL || !sock_is_inet_dgram(sock) || sock->real_fd < 0)
        return 0;
    size_t offset = 0;
    bool asked_v4 = false, as_v4 = false;
    while (offset + guest_cmsg_hdr_size(abi) <= size) {
        struct guest_cmsghdr_marshaled cmsg;
        const uint8_t *data;
        size_t len;
        if (!guest_cmsg_parse(abi, control, size, &offset, &cmsg, &data, &len))
            return _EINVAL;
        if (!asked_v4) {
            as_v4 = goes_as_v4(sock, name);
            asked_v4 = true;
        }
        int err = 0;
        if (cmsg.level == IPPROTO_UDP && sock_is_udp(sock)) {
            uint16_t segment;
            if (cmsg.type != UDP_SEGMENT_ || len != sizeof(segment))
                return _EINVAL;
            memcpy(&segment, data, sizeof(segment));
            ctl->segment = segment;
        } else if (cmsg.level == SOL_SOCKET_) {
            err = ctl_socket_level(sock, cmsg.type, len);
        } else if (cmsg.level == IPPROTO_IP && as_v4) {
            err = ctl_v4(ctl, sock->socket.domain == AF_INET6_, cmsg.type, data, len);
        } else if (cmsg.level == IPPROTO_IPV6 && sock->socket.domain == AF_INET6_) {
            err = ctl_v6(ctl, as_v4, cmsg.type, data, len);
        }
        if (err < 0)
            return err;
    }
    // A private namespace's loopback is not the host's network, and what a raw
    // socket sends takes none of these on the host but by its options.
    if (sock->socket.net_emul || (sock->socket.domain == AF_INET_ && !sock_is_udp(sock)))
        ctl->len = 0;
    if (sock->socket.net_emul)
        ctl->ttl = 0;
    return 0;
}

bool inet_dgram_send_wanted(struct fd *sock, int_t flags, const struct inet_send_ctl *ctl) {
    if (ctl != NULL && (ctl->len != 0 || ctl->ttl != 0 || ctl->segment > 0))
        return true;
    return sock_is_udp(sock) && sock->real_fd >= 0 && ((flags & MSG_MORE_) ||
        (sock->socket.wants & (SOCK_WANTS_SEGMENT | SOCK_WANTS_CORK)) || sock->socket.udp_cork != NULL);
}

// A connected socket sends to another address as well, and stays connected; on
// Darwin that is EISCONN. So it goes from a socket of its own on the same port,
// there for as long as that takes. What arrives for it meanwhile is from others
// than the peer, which the connected one would not have been given.
static ssize_t send_past_peer(struct fd *sock, const struct msghdr *msg, int flags) {
#if defined(__APPLE__)
    static const struct {
        int level, option;
    } same[] = {
        {SOL_SOCKET, SO_BROADCAST},
        {IPPROTO_IP, IP_TTL}, {IPPROTO_IP, IP_TOS}, {IPPROTO_IP, IP_DONTFRAG},
        {IPPROTO_IP, IP_MULTICAST_TTL}, {IPPROTO_IP, IP_MULTICAST_LOOP}, {IPPROTO_IP, IP_MULTICAST_IF},
        {IPPROTO_IPV6, IPV6_V6ONLY}, {IPPROTO_IPV6, IPV6_UNICAST_HOPS}, {IPPROTO_IPV6, IPV6_TCLASS},
        {IPPROTO_IPV6, IPV6_DONTFRAG}, {IPPROTO_IPV6, IPV6_MULTICAST_HOPS},
        {IPPROTO_IPV6, IPV6_MULTICAST_LOOP}, {IPPROTO_IPV6, IPV6_MULTICAST_IF},
    };
    static lock_t port_lock = LOCK_INITIALIZER;
    struct sockaddr_storage own;
    socklen_t own_len = sizeof(own);
    if (getsockname(sock->real_fd, (struct sockaddr *) &own, &own_len) < 0)
        return -1;
    net_main_beside(sock, &own);
    int other = socket(own.ss_family, SOCK_DGRAM, 0);
    if (other < 0)
        return -1;
    int on = 1, size = UDP_HOST_SNDBUF;
    (void) setsockopt(other, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    (void) setsockopt(other, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    for (size_t i = 0; i < sizeof(same) / sizeof(same[0]); i++) {
        int value;
        socklen_t len = sizeof(value);
        if (getsockopt(sock->real_fd, same[i].level, same[i].option, &value, &len) == 0)
            (void) setsockopt(other, same[i].level, same[i].option, &value, len);
    }
    // Both have to allow the other the port, at the moment it is taken.
    int was = 0;
    socklen_t len = sizeof(was);
    lock(&port_lock, 0);
    (void) getsockopt(sock->real_fd, SOL_SOCKET, SO_REUSEPORT, &was, &len);
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    int bound = bind(other, (struct sockaddr *) &own, own_len);
    int saved_errno = errno;
    was = was != 0;
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_REUSEPORT, &was, sizeof(was));
    unlock(&port_lock);
    ssize_t res = bound;
    if (bound == 0) {
        res = sendmsg(other, msg, flags);
        saved_errno = errno;
    }
    close(other);
    errno = saved_errno;
    return res;
#else
    return sendmsg(sock->real_fd, msg, flags);
#endif
}

// bind() on the host. For the port of a socket that takes IPv4 as well, Darwin
// looks only at the IPv6 sockets, and gives it one that an IPv4 socket has: that
// one then got all that came for this one by IPv4. (It is so for UDP alone, and
// an IPv4 socket is never given the port of such a one.) So an IPv4 socket picks
// the port, and keeps it until this one has it too, which Darwin allows.
int udp_host_bind(struct fd *sock, const void *addr, socklen_t len) {
#if defined(__APPLE__)
    struct sockaddr_in6 six;
    if (sock_is_udp(sock) && len >= sizeof(six) && ((const struct sockaddr *) addr)->sa_family == AF_INET6) {
        memcpy(&six, addr, sizeof(six));
        bool pick = six.sin6_port == 0 && IN6_IS_ADDR_UNSPECIFIED(&six.sin6_addr) && !sock_host_v6only(sock);
        // Another IPv6 socket can have the port that was picked.
        for (int tries = 0; pick && tries < 16; tries++) {
            int four = socket(AF_INET, SOCK_DGRAM, 0);
            if (four < 0)
                break;
            struct sockaddr_in any = {.sin_family = AF_INET};
            socklen_t any_len = sizeof(any);
            int res = -1;
            pick = bind(four, (struct sockaddr *) &any, sizeof(any)) == 0 &&
                getsockname(four, (struct sockaddr *) &any, &any_len) == 0;
            if (pick) {
                six.sin6_port = any.sin_port;
                res = bind(sock->real_fd, (struct sockaddr *) &six, sizeof(six));
            }
            int saved_errno = errno;
            close(four);
            errno = saved_errno;
            if (pick && (res == 0 || errno != EADDRINUSE))
                return res;
        }
    }
#endif
    return bind(sock->real_fd, addr, len);
}

// The port that a first send gives a socket without one, from the same.
static void udp_host_autobind(struct fd *sock) {
#if defined(__APPLE__)
    if (sock->socket.domain != AF_INET6_ || !sock_is_udp(sock) || sock->socket.net_emul || sock->socket.udp_has_port)
        return;
    struct sockaddr_in6 own = {0};
    socklen_t len = sizeof(own);
    int saved_errno = errno;
    if (getsockname(sock->real_fd, (struct sockaddr *) &own, &len) == 0 && own.sin6_port == 0) {
        own = (struct sockaddr_in6) {.sin6_family = AF_INET6};
        (void) udp_host_bind(sock, &own, sizeof(own));
    }
    sock->socket.udp_has_port = true;
    errno = saved_errno;
#else
    (void) sock;
#endif
}

ssize_t udp_host_sendmsg(struct fd *sock, const struct msghdr *msg, int flags) {
    size_t len = 0;
    for (size_t i = 0; i < (size_t) msg->msg_iovlen; i++)
        len += msg->msg_iov[i].iov_len;
    if (len > (sock->socket.domain == AF_INET6_ ? UDP6_PAYLOAD_MAX : UDP4_PAYLOAD_MAX)) {
        errno = EMSGSIZE;
        return -1;
    }
    int through_tun = net_main_send(sock, msg);
    if (through_tun != NET_MAIN_HOSTS) {
        errno = 0;      // (an error is the guest's already)
        return through_tun;
    }
    udp_host_autobind(sock);
    net_main_said(sock, msg);
    ssize_t res = sock_host_is_unix_dgram(sock) ? host_unix_dgram_sendmsg(sock->real_fd, msg, flags) :
        sendmsg(sock->real_fd, msg, flags);
    if (res < 0 && errno == EISCONN && msg->msg_name != NULL && sock_is_udp(sock) && !sock->socket.net_emul)
        res = send_past_peer(sock, msg, flags);
    if (res < 0)
        errno = host_unreachable_errno(msg->msg_name, errno);
    return res;
}

// One datagram, for as long as it takes. `first`: nothing of this call has been
// sent, so the caller can be told of anything that went wrong.
static ssize_t send_piece(struct fd *sock, struct msghdr *msg, int real_flags, bool first,
        struct socket_io_wait *wait) {
    bool refused = false;
    int full = 0;
    while (1) {
        errno = 0;
        ssize_t res = udp_host_sendmsg(sock, msg, real_flags);
        if (res >= 0)
            return res;
        if (socket_should_retry_io_eintr(sock, real_flags))
            continue;
        if (socket_should_retry_io_eagain(sock, real_flags)) {
            int err = socket_wait_ready(sock, POLLOUT, wait);
            if (err < 0) {
                errno = 0;
                return err;
            }
            continue;
        }
        if (first || errno == 0)
            return res;
        // The answer to an earlier datagram of this call, which on Linux is
        // the next call's to hear. Told once, it is gone, and sending this one
        // brings it about again.
        if (errno == ECONNREFUSED && !refused) {
            refused = true;
            continue;
        }
        // The interface's queue is full of this call's own datagrams; Linux
        // would hold the rest in its own. A few milliseconds empty it, and what
        // still finds no room is lost, as it may be on any network.
        if ((errno == ENOBUFS || errno == EAGAIN || errno == EWOULDBLOCK) && full++ < 4) {
            struct pollfd p = {.fd = sock->real_fd, .events = POLLOUT};
            (void) poll(&p, 1, 1);
            usleep(1000);
            continue;
        }
        return -1;
    }
}

static int_t send_datagrams(struct fd *sock, char *data, size_t len, const void *name, uint_t name_len,
        int_t flags, const struct inet_send_ctl *ctl) {
    int64_t segment = 0;
    if (ctl->segment >= 0)
        segment = ctl->segment;
    else if (sock->socket.wants & SOCK_WANTS_SEGMENT)
        (void) sockopt_kept_value(sock, IPPROTO_UDP, UDP_SEGMENT_, &segment);
    if (segment > 0 && len > (size_t) segment) {
        int64_t no_check = sock->socket.so_no_check;
        if (sock->socket.domain == AF_INET6_)
            (void) sockopt_kept_value(sock, IPPROTO_UDP, UDP_NO_CHECK6_TX_, &no_check);
        if (len > (size_t) segment * UDP_SEGMENTS_MAX || no_check)
            return _EINVAL;
    } else {
        segment = (int64_t) len;
    }
    int real_flags = sock_flags_to_real(flags & ~MSG_MORE_);

    // Darwin takes an IPv4 time to live with no datagram, only of a socket.
    int old_ttl = 0;
    static lock_t ttl_lock = LOCK_INITIALIZER;
    if (ctl->ttl != 0) {
        lock(&ttl_lock, 0);
        socklen_t size = sizeof(old_ttl);
        if (getsockopt(sock->real_fd, IPPROTO_IP, IP_TTL, &old_ttl, &size) == 0)
            (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_TTL, &ctl->ttl, sizeof(ctl->ttl));
        real_flags |= MSG_DONTWAIT;
    }
    struct iovec iov;
    struct msghdr msg = {
        .msg_name = (void *) name, .msg_namelen = name != NULL ? name_len : 0,
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = ctl->len != 0 ? (void *) ctl->control : NULL, .msg_controllen = (socklen_t) ctl->len,
    };
    struct socket_io_wait wait = {};
    ssize_t res = 0;
    socket_force_host_nonblock(sock);
    TASK_MAY_BLOCK {
        size_t at = 0;
        do {
            iov.iov_base = data + at;
            iov.iov_len = len - at < (size_t) segment ? len - at : (size_t) segment;
            res = send_piece(sock, &msg, real_flags, at == 0, &wait);
            if (res < 0)
                break;
            at += iov.iov_len;
        } while (at < len);
        // (What was sent was sent, and the rest is a datagram lost.)
        if (res >= 0 || at != 0)
            res = (ssize_t) len;
    }
    int saved_errno = errno;
    if (ctl->ttl != 0) {
        if (old_ttl != 0)
            (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_TTL, &old_ttl, sizeof(old_ttl));
        unlock(&ttl_lock);
    }
    if (res >= 0)
        return (int_t) res;
    errno = saved_errno;
    if (errno == 0)
        return (int_t) res;
    int err = errno_map_flags(flags & MSG_NOSIGNAL_);
    sock_translate_err(sock, &err);
    return err;
}

static int_t send_corked(struct fd *sock, struct udp_cork *cork, int_t flags) {
    int_t res = send_datagrams(sock, cork->data, cork->len, cork->name_len != 0 ? &cork->name : NULL,
            cork->name_len, flags, &cork->ctl);
    free(cork);
    return res;
}

int_t inet_dgram_send(struct fd *sock, const struct iovec *iov, size_t iov_count,
        const struct sockaddr_max_ *name, uint_t name_len, int_t flags, const struct inet_send_ctl *ctl) {
    static const struct inet_send_ctl no_ctl = {.segment = -1};
    if (ctl == NULL)
        ctl = &no_ctl;
    size_t max = sock->socket.domain == AF_INET6_ ? UDP6_PAYLOAD_MAX : UDP4_PAYLOAD_MAX;
    size_t len = 0;
    for (size_t i = 0; i < iov_count; i++)
        len += iov[i].iov_len;
    bool udp = sock_is_udp(sock);
    if (len > max)
        return _EMSGSIZE;

    bool more = udp && ((flags & MSG_MORE_) || (sock->socket.wants & SOCK_WANTS_CORK));
    lock(&udp_cork_lock, 0);
    struct udp_cork *cork = sock->socket.udp_cork;
    if (cork != NULL || more) {
        int err = 0;
        if (cork == NULL) {
            struct sockaddr_storage peer;
            socklen_t peer_len = sizeof(peer);
            if (name == NULL && getpeername(sock->real_fd, (struct sockaddr *) &peer, &peer_len) < 0)
                err = _EDESTADDRREQ;
            else if ((cork = malloc(sizeof(*cork))) == NULL)
                err = _ENOMEM;
            if (err < 0) {
                unlock(&udp_cork_lock);
                return err;
            }
            cork->len = 0;
            cork->name_len = name != NULL ? name_len : 0;
            if (name != NULL)
                memcpy(&cork->name, name, name_len);
            cork->ctl = *ctl;
            sock->socket.udp_cork = cork;
        }
        if (cork->len + len > max) {
            // As Linux: what was held back goes with it.
            sock->socket.udp_cork = NULL;
            unlock(&udp_cork_lock);
            free(cork);
            return _EMSGSIZE;
        }
        for (size_t i = 0; i < iov_count; i++) {
            memcpy(cork->data + cork->len, iov[i].iov_base, iov[i].iov_len);
            cork->len += iov[i].iov_len;
        }
        if (!more)
            sock->socket.udp_cork = NULL;
        unlock(&udp_cork_lock);
        if (more)
            return (int_t) len;
        int_t res = send_corked(sock, cork, flags);
        return res < 0 ? res : (int_t) len;
    }
    unlock(&udp_cork_lock);

    char *data = iov_count == 1 ? iov[0].iov_base : NULL;
    char *copy = NULL;
    if (iov_count != 1) {
        data = copy = malloc(len != 0 ? len : 1);
        if (copy == NULL)
            return _ENOMEM;
        size_t at = 0;
        for (size_t i = 0; i < iov_count; i++) {
            memcpy(copy + at, iov[i].iov_base, iov[i].iov_len);
            at += iov[i].iov_len;
        }
    }
    int_t res = send_datagrams(sock, data, len, name, name_len, flags, ctl);
    free(copy);
    return res;
}

static struct udp_cork *cork_take(struct fd *sock) {
    lock(&udp_cork_lock, 0);
    struct udp_cork *cork = sock->socket.udp_cork;
    sock->socket.udp_cork = NULL;
    unlock(&udp_cork_lock);
    return cork;
}

void udp_uncork(struct fd *sock) {
    struct udp_cork *cork = cork_take(sock);
    if (cork != NULL)
        (void) send_corked(sock, cork, MSG_NOSIGNAL_);
}
void udp_cork_free(struct fd *sock) {
    free(cork_take(sock));
}

// ---- SO_ATTACH_FILTER ----
//
// Linux runs the program as a datagram arrives; here the host has it by then, and it is
// run when somebody asks for the datagram. It is shown the UDP header and what follows,
// with an IP header before them for those that look there.
#define UDP_HEAD 8

struct dgram_filter {
    unsigned count;
    struct sock_filter_op ops[];
};

static __thread size_t dgram_filter_most;

size_t dgram_filter_run(const struct fd *sock, const struct net_stack_ends *from, uint8_t protocol,
        const uint8_t *data, size_t len) {
    const struct dgram_filter *filter = atomic_load(&sock->socket.dgram_filter);
    if (filter == NULL)
        return SIZE_MAX;
    // (A raw IPv4 socket has the IP header in its data.)
    const bool raw4 = sock_is_icmp(sock) && sock->socket.type == SOCK_RAW_ && sock->socket.domain == AF_INET_;
    size_t made = len;
    uint8_t *packet = raw4 ? NULL : net_packet_make(from->v6, protocol, from->src, from->dst, 0, NULL, data, len, &made);
    if (packet == NULL && !raw4)
        return 0;
    const struct sock_filter_packet seen = {
        .data = raw4 ? data : packet, .len = made, .start = made - len, .net = 0,
        .protocol = from->v6 ? 0x86dd : 0x0800, .ifindex = from->oif,
        .hatype = from->oif == NET_NS_LO_INDEX ? 772 : 1, // ARPHRD_LOOPBACK, ARPHRD_ETHER
    };
    const size_t most = sock_filter_run(filter->ops, filter->count, &seen);
    free(packet);
    return most;
}

bool dgram_filter_takes(struct fd *sock, const struct net_stack_ends *from) {
    dgram_filter_most = SIZE_MAX;
    if (!sock_is_filtered(sock))
        return true;
    const bool icmp = sock_is_icmp(sock);
    const size_t head = icmp ? 0 : UDP_HEAD;
    uint8_t *datagram = malloc(head + UDP6_PAYLOAD_MAX);
    size_t most = 0;
    const ssize_t n = datagram == NULL ? -1 : recv(sock->real_fd, datagram + head, UDP6_PAYLOAD_MAX, MSG_PEEK | MSG_DONTWAIT);
    if (n >= 0) {
        if (!icmp) {
            const uint16_t len = htons((uint16_t) (n + UDP_HEAD));
            memcpy(datagram, &from->sport, 2);
            memcpy(datagram + 2, &from->dport, 2);
            memcpy(datagram + 4, &len, 2);
            memset(datagram + 6, 0, 2);
        }
        most = dgram_filter_run(sock, from, !icmp ? IPPROTO_UDP : from->v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP,
                datagram, (size_t) n + head);
        dgram_filter_most = most > head ? most - head : 0;
    }
    free(datagram);
    return most != 0;
}

ssize_t dgram_filter_cut(const struct fd *sock, ssize_t n) {
    return n > 0 && sock_is_filtered(sock) && (size_t) n > dgram_filter_most ? (ssize_t) dgram_filter_most : n;
}

// An ICMP socket in a private network runs it as a message comes (net_emul_icmp_deliver).
static void dgram_filter_hold(struct fd *sock, bool begin) {
    if (sock->socket.net_emul_icmp)
        net_emul_icmp_hold(begin);
    else
        sock_hearing(sock, begin);
}

void dgram_filter_free(struct fd *sock) {
    if (!sock_is_filtered(sock))
        return;
    dgram_filter_hold(sock, true);
    struct dgram_filter *old = atomic_exchange(&sock->socket.dgram_filter, NULL);
    dgram_filter_hold(sock, false);
    free(old);
}

int dgram_filter_set(struct fd *sock, struct sock_filter_op *ops, unsigned count) {
    struct dgram_filter *filter = NULL;
    if (ops != NULL) {
        filter = malloc(sizeof(*filter) + count * sizeof(*ops));
        if (filter == NULL) {
            free(ops);
            return _ENOMEM;
        }
        filter->count = count;
        memcpy(filter->ops, ops, count * sizeof(*ops));
        free(ops);
    }
    dgram_filter_hold(sock, true);
    // What is here came under the one before.
    if (sock_hears_filtered(sock))
        (void) sock_ping_heard(sock);
    struct dgram_filter *old = atomic_exchange(&sock->socket.dgram_filter, filter);
    dgram_filter_hold(sock, false);
    free(old);
    return filter == NULL && old == NULL ? _ENOENT : 0;
}

unsigned dgram_filter_get(struct fd *sock, struct sock_filter_op *out, unsigned max) {
    dgram_filter_hold(sock, true);
    const struct dgram_filter *filter = atomic_load(&sock->socket.dgram_filter);
    const unsigned count = filter == NULL ? 0 : filter->count;
    if (count != 0 && out != NULL)
        memcpy(out, filter->ops, (count < max ? count : max) * sizeof(*out));
    dgram_filter_hold(sock, false);
    return count;
}
