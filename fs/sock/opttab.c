// The socket options the host has no use for, as one table: what each takes,
// what it says before it was set, and on which sockets it is there at all.
// Measured on Linux 6.18 with every value and length tests/manual/sockopt_table.c
// tries. A value set is kept with the socket, said back, saved with it in a
// checkpoint, and copied to the connections a listener accepts.
//
// Taking an option and doing nothing is right for a hint (a pacing rate, a
// retransmission limit) and for one that speaks only when something happens
// that cannot happen here (SO_RXQ_OVFL counts what was dropped, IP_RECVFRAGSIZE
// speaks of fragments). It is wrong for a promise: a program that turned
// UDP_ENCAP on would go on to hand over what it wants wrapped, one with
// IP_MINTTL would believe itself guarded. Those are NOT_ON: there to be read,
// and to be turned off, and ENOPROTOOPT to turn on, which is what a Linux
// without them says and every program handles.
#include <string.h>
#include <stdlib.h>
#include "fs/sock/sock_internal.h"
#include "kernel/time.h"

enum { UDP_CORK_ = 1, UDP_SEGMENT_ = 103 };

// Sockets an option is there on.
#define T4 1        // IPv4 stream
#define U4 2        // IPv4 datagram
#define T6 4
#define U6 8
#define R4 16       // raw
#define R6 32
#define LO 64       // local
#define NL 128      // netlink
#define EM 256      // IPv4, in a private network namespace: the host's is not an inet socket
#define PK 512       // packet
#define EI 1024      // IPv4's ICMP, in a private network namespace
#define ANY_ (0xff | PK)
#define TCP_ (T4 | T6)
#define UDP_ (U4 | U6)
#define V6_ (T6 | U6 | R6)
#define INET_ (T4 | U4 | R4 | V6_)

enum rule {
    FLAG,           // any int: on when it is not 0
    RANGE,          // lo to hi, else EINVAL
    ZERO,           // taken, and always says 0
    READ_ONLY,      // lo is the error a set gets
    NOT_ON,         // 0 only
};

struct opt_row {
    dword_t level;
    byte_t option;
    uint16_t on;
    byte_t rule;
    byte_t width;   // of what a get says: 4, 8, or 0 for nothing at all
    bool net_cap;   // turning it on takes CAP_NET_RAW or CAP_NET_ADMIN
    int64_t def, lo, hi;
};

static const struct opt_row table[] = {
    {SOL_SOCKET_, 14, ANY_, ZERO, .width = 4},                       // SO_BSDCOMPAT
    {SOL_SOCKET_, SO_SNDLOWAT_, ANY_, READ_ONLY, .width = 4, .def = 1, .lo = _ENOPROTOOPT},
    {SOL_SOCKET_, SO_PASSSEC_, LO | NL, FLAG, .width = 4},           // no labels to pass
    {SOL_SOCKET_, SO_PASSSEC_, INET_, READ_ONLY, .width = 0, .def = _EOPNOTSUPP, .lo = _EOPNOTSUPP},
    {SOL_SOCKET_, 40, ANY_, FLAG, .width = 4},                       // SO_RXQ_OVFL
    {SOL_SOCKET_, 41, ANY_, FLAG, .width = 4},                       // SO_WIFI_STATUS
    {SOL_SOCKET_, 43, ANY_, FLAG, .width = 4},                       // SO_NOFCS
    {SOL_SOCKET_, 45, ANY_, FLAG, .width = 4},                       // SO_SELECT_ERR_QUEUE
    {SOL_SOCKET_, 48, ANY_, READ_ONLY, .width = 4, .def = 64, .lo = _ENOPROTOOPT},   // SO_BPF_EXTENSIONS
    {SOL_SOCKET_, 56, ANY_, READ_ONLY, .width = 4, .lo = _ENOPROTOOPT},              // SO_INCOMING_NAPI_ID
    {SOL_SOCKET_, 72, ANY_, RANGE, .width = 4, .lo = 0, .hi = 3},    // SO_BUF_LOCK
    {SOL_SOCKET_, 73, ANY_, READ_ONLY, .width = 4, .lo = _EOPNOTSUPP},               // SO_RESERVE_MEM
    {SOL_SOCKET_, SO_TXREHASH_, TCP_, RANGE, .width = 4, .def = 1, .lo = -1, .hi = 1},
    {SOL_SOCKET_, SO_TXREHASH_, ANY_ & ~TCP_, READ_ONLY, .width = 0, .def = _EOPNOTSUPP, .lo = _EOPNOTSUPP},
    {SOL_SOCKET_, SO_RCVMARK_, ANY_, FLAG, .width = 4},
    {SOL_SOCKET_, SO_PASSPIDFD_, LO, FLAG, .width = 4},
    {SOL_SOCKET_, SO_PASSPIDFD_, ANY_ & ~LO, READ_ONLY, .width = 0, .def = _EOPNOTSUPP, .lo = _EOPNOTSUPP},

    // AOK answers a netlink socket itself, so these have no host to go to.
    {SOL_SOCKET_, 1, NL, FLAG, .width = 4},                          // SO_DEBUG
    {SOL_SOCKET_, SO_REUSEADDR_, NL, FLAG, .width = 4},
    {SOL_SOCKET_, 5, NL, FLAG, .width = 4},                          // SO_DONTROUTE
    {SOL_SOCKET_, SO_BROADCAST_, NL, FLAG, .width = 4},
    {SOL_SOCKET_, SO_KEEPALIVE_, NL, FLAG, .width = 4},
    {SOL_SOCKET_, 10, NL, FLAG, .width = 4},                         // SO_OOBINLINE
    {SOL_SOCKET_, SO_LINGER_, NL, READ_ONLY, .width = 8},
    {SOL_SOCKET_, SO_REUSEPORT_, NL, FLAG, .width = 4},
    {SOL_SOCKET_, SO_RCVLOWAT_, NL, RANGE, .width = 4, .def = 1, .lo = 0, .hi = INT32_MAX},
    // sd-netlink ends its manager if it cannot set the first of these.
    {SOL_NETLINK_, NETLINK_PKTINFO_, NL, FLAG, .width = 4},
    {SOL_NETLINK_, 4, NL, FLAG, .width = 4},                         // NETLINK_BROADCAST_ERROR
    {SOL_NETLINK_, 8, NL, FLAG, .width = 4},                         // NETLINK_LISTEN_ALL_NSID

    // An IPv6 socket has IPv4's settings too, for the IPv4 it carries. The
    // host has none, so but for the packet information they are only kept. Nor
    // has it for a socket of a private network namespace.
    {IPPROTO_IP, IP_TOS_, V6_ | EM | EI, RANGE, .width = 4, .lo = 0, .hi = 255},
    {IPPROTO_IP, IP_TTL_, V6_ | EM | EI, RANGE, .width = 4, .def = 64, .lo = 1, .hi = 255},
    {IPPROTO_IP, IP_PKTINFO_, V6_ | EM, FLAG, .width = 4},
    {IPPROTO_IP, IP_RECVTTL_, V6_ | EM, FLAG, .width = 4},
    {IPPROTO_IP, IP_RECVTOS_, V6_ | EM, FLAG, .width = 4},
    {IPPROTO_IP, IP_MULTICAST_TTL_, U6 | R6, RANGE, .width = 4, .def = 1, .lo = 0, .hi = 255},
    {IPPROTO_IP, IP_MULTICAST_LOOP_, U6 | R6, FLAG, .width = 4, .def = 1},

    {IPPROTO_IP, IP_HDRINCL_, INET_ & ~R4, READ_ONLY, .width = 4, .lo = _ENOPROTOOPT},
    {IPPROTO_IP, 5, INET_ & ~R4, READ_ONLY, .width = 4, .lo = _EINVAL},              // IP_ROUTER_ALERT
    {IPPROTO_IP, 6, INET_, FLAG, .width = 4},                        // IP_RECVOPTS
    {IPPROTO_IP, 9, TCP_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},                // IP_PKTOPTIONS
    {IPPROTO_IP, IP_MTU_DISCOVER_, INET_, RANGE, .width = 4, .def = 1, .lo = 0, .hi = 5},
    {IPPROTO_IP, IP_FREEBIND_, INET_, FLAG, .width = 4},
    {IPPROTO_IP, 18, INET_, FLAG, .width = 4},                       // IP_PASSSEC
    {IPPROTO_IP, IP_TRANSPARENT_, INET_, FLAG, .width = 4, .net_cap = true},
    {IPPROTO_IP, IP_RECVORIGDSTADDR_, INET_, FLAG, .width = 4},
    {IPPROTO_IP, 21, INET_, NOT_ON, .width = 4},                     // IP_MINTTL
    {IPPROTO_IP, 22, INET_ & ~R4, READ_ONLY, .width = 4, .lo = _ENOPROTOOPT},        // IP_NODEFRAG
    {IPPROTO_IP, 23, INET_, NOT_ON, .width = 4},                     // IP_CHECKSUM
    {IPPROTO_IP, 24, INET_, FLAG, .width = 4},                       // IP_BIND_ADDRESS_NO_PORT
    {IPPROTO_IP, 25, TCP_, READ_ONLY, .width = 4, .lo = _EINVAL},    // IP_RECVFRAGSIZE
    {IPPROTO_IP, 25, INET_ & ~TCP_, FLAG, .width = 4},
    {IPPROTO_IP, 26, INET_, RANGE, .width = 4, .lo = 0, .hi = 1},    // IP_RECVERR_RFC4884
    {IPPROTO_IP, IP_MULTICAST_TTL_, TCP_, READ_ONLY, .width = 4, .def = 1, .lo = _EINVAL},
    {IPPROTO_IP, IP_MULTICAST_LOOP_, TCP_, FLAG, .width = 4, .def = 1},
    // (Of the groups joined on the host, a socket hears its own only.)
    {IPPROTO_IP, 49, INET_ & ~V6_, RANGE, .width = 4, .def = 1, .lo = 0, .hi = 1},   // IP_MULTICAST_ALL
    {IPPROTO_IP, 49, V6_, RANGE, .width = 4, .lo = 0, .hi = 1},

    {IPPROTO_TCP, 16, TCP_, RANGE, .width = 4, .lo = 0, .hi = 1},    // TCP_THIN_LINEAR_TIMEOUTS
    {IPPROTO_TCP, 17, TCP_, RANGE, .width = 4, .lo = 0, .hi = 1},    // TCP_THIN_DUPACK, see kept_value
    {IPPROTO_TCP, 19, TCP_, READ_ONLY, .width = 4, .lo = _EPERM},    // TCP_REPAIR, and its two
    {IPPROTO_TCP, 20, TCP_, READ_ONLY, .width = 0, .def = _EINVAL, .lo = _EPERM},
    {IPPROTO_TCP, 21, TCP_, READ_ONLY, .width = 0, .def = _EINVAL, .lo = _EINVAL},
    {IPPROTO_TCP, TCP_TIMESTAMP_, TCP_, READ_ONLY, .width = 4, .lo = _EPERM},
    {IPPROTO_TCP, TCP_NOTSENT_LOWAT_, TCP_, RANGE, .width = 4, .lo = INT32_MIN, .hi = INT32_MAX},
    {IPPROTO_TCP, 26, TCP_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},              // TCP_CC_INFO
    {IPPROTO_TCP, 27, TCP_, NOT_ON, .width = 4},                     // TCP_SAVE_SYN
    {IPPROTO_TCP, 28, TCP_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},              // TCP_SAVED_SYN
    {IPPROTO_TCP, 29, TCP_, READ_ONLY, .width = 0, .def = _EINVAL, .lo = _EPERM},    // TCP_REPAIR_WINDOW
    {IPPROTO_TCP, 30, TCP_, RANGE, .width = 4, .lo = 0, .hi = 1},    // TCP_FASTOPEN_CONNECT
    {IPPROTO_TCP, 31, TCP_, READ_ONLY, .width = 0, .lo = _ENOENT},   // TCP_ULP: none to be had
    {IPPROTO_TCP, 34, TCP_, RANGE, .width = 4, .lo = 0, .hi = 1},    // TCP_FASTOPEN_NO_COOKIE
    {IPPROTO_TCP, TCP_INQ_, TCP_, RANGE, .width = 4, .lo = 0, .hi = 1},
    {IPPROTO_TCP, 37, TCP_, NOT_ON, .width = 4},                     // TCP_TX_DELAY
    {IPPROTO_TCP, 43, TCP_, READ_ONLY, .width = 4, .lo = _ENOPROTOOPT},              // TCP_IS_MPTCP
    {IPPROTO_TCP, 44, TCP_, RANGE, .width = 4, .def = 120000, .lo = 1000, .hi = 120000},     // TCP_RTO_MAX_MS
    {IPPROTO_TCP, 45, TCP_, RANGE, .width = 4, .def = 200000, .lo = 4001, .hi = 200000},     // TCP_RTO_MIN_US
    {IPPROTO_TCP, 46, TCP_, RANGE, .width = 4, .def = 200000, .lo = 4001, .hi = 200000},     // TCP_DELACK_MAX_US

    {IPPROTO_UDP, UDP_CORK_, UDP_, FLAG, .width = 4},
    {IPPROTO_UDP, 100, UDP_, NOT_ON, .width = 4},                    // UDP_ENCAP
    {IPPROTO_UDP, 101, UDP_, FLAG, .width = 4},                      // UDP_NO_CHECK6_TX
    {IPPROTO_UDP, 102, UDP_, FLAG, .width = 4},                      // UDP_NO_CHECK6_RX
    {IPPROTO_UDP, UDP_SEGMENT_, UDP_, RANGE, .width = 4, .lo = 0, .hi = 65535},
    {IPPROTO_UDP, 104, UDP_, FLAG, .width = 4},                      // UDP_GRO: may join, need not

    {IPPROTO_IPV6, IPV6_2292PKTINFO_, V6_, FLAG, .width = 4},
    {IPPROTO_IPV6, 3, V6_, FLAG, .width = 4},                        // IPV6_2292HOPOPTS
    {IPPROTO_IPV6, 4, V6_, FLAG, .width = 4},                        // IPV6_2292DSTOPTS
    {IPPROTO_IPV6, 5, V6_, FLAG, .width = 4},                        // IPV6_2292RTHDR
    {IPPROTO_IPV6, IPV6_2292HOPLIMIT_, V6_, FLAG, .width = 4},
    {IPPROTO_IPV6, 11, V6_, NOT_ON, .width = 4},                     // IPV6_FLOWINFO
    {IPPROTO_IPV6, IPV6_MULTICAST_HOPS_, T6, READ_ONLY, .width = 4, .def = 1, .lo = _ENOPROTOOPT},
    {IPPROTO_IPV6, IPV6_MULTICAST_LOOP_, T6, FLAG, .width = 4, .def = 1},
    {IPPROTO_IPV6, 22, V6_ & ~R6, READ_ONLY, .width = 4, .lo = _ENOPROTOOPT},        // IPV6_ROUTER_ALERT
    {IPPROTO_IPV6, IPV6_MTU_DISCOVER_, V6_, RANGE, .width = 4, .def = 1, .lo = 0, .hi = 5},
    {IPPROTO_IPV6, 29, V6_, FLAG, .width = 4, .def = 1},             // IPV6_MULTICAST_ALL
    {IPPROTO_IPV6, 30, V6_, FLAG, .width = 4},                       // IPV6_ROUTER_ALERT_ISOLATE
    {IPPROTO_IPV6, 31, V6_, RANGE, .width = 4, .lo = 0, .hi = 1},    // IPV6_RECVERR_RFC4884
    {IPPROTO_IPV6, 33, V6_, FLAG, .width = 4},                       // IPV6_FLOWINFO_SEND
    {IPPROTO_IPV6, 53, V6_, FLAG, .width = 4},                       // IPV6_RECVHOPOPTS
    {IPPROTO_IPV6, 54, V6_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},              // IPV6_HOPOPTS
    {IPPROTO_IPV6, 55, V6_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},              // IPV6_RTHDRDSTOPTS
    {IPPROTO_IPV6, 56, V6_, FLAG, .width = 4},                       // IPV6_RECVRTHDR
    {IPPROTO_IPV6, 57, V6_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},              // IPV6_RTHDR
    {IPPROTO_IPV6, 58, V6_, FLAG, .width = 4},                       // IPV6_RECVDSTOPTS
    {IPPROTO_IPV6, 59, V6_, READ_ONLY, .width = 0, .lo = _ENOPROTOOPT},              // IPV6_DSTOPTS
    {IPPROTO_IPV6, 60, V6_, FLAG, .width = 4},                       // IPV6_RECVPATHMTU
    {IPPROTO_IPV6, 62, V6_, FLAG, .width = 4},                       // IPV6_DONTFRAG
    {IPPROTO_IPV6, 70, V6_, FLAG, .width = 4, .def = 1},             // IPV6_AUTOFLOWLABEL
    {IPPROTO_IPV6, 73, V6_, NOT_ON, .width = 4},                     // IPV6_MINHOPCOUNT
    {IPPROTO_IPV6, IPV6_RECVORIGDSTADDR_, V6_, FLAG, .width = 4},
    {IPPROTO_IPV6, 75, V6_, FLAG, .width = 4, .net_cap = true},      // IPV6_TRANSPARENT
    {IPPROTO_IPV6, 77, V6_, FLAG, .width = 4},                       // IPV6_RECVFRAGSIZE
    {IPPROTO_IPV6, 78, V6_, FLAG, .width = 4},                       // IPV6_FREEBIND
};

static unsigned sock_kind(const struct fd *sock) {
    bool v6 = sock->socket.domain == AF_INET6_;
    switch (sock->socket.domain) {
        case AF_LOCAL_: return LO;
        case AF_NETLINK_: return NL;
        case PF_PACKET_: return PK;
        case AF_INET_: case AF_INET6_: break;
        default: return 0;
    }
    const unsigned here = v6 || !sock->socket.net_emul ? 0 : sock->socket.net_emul_icmp ? EI : EM;
    switch (sock->socket.type) {
        case SOCK_STREAM_: return v6 ? T6 : T4 | here;
        case SOCK_DGRAM_: return v6 ? U6 : U4 | here;
    }
    return v6 ? R6 : R4 | here;
}

static const struct opt_row *find_row(const struct fd *sock, dword_t level, dword_t option) {
    unsigned kind = sock_kind(sock);
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
        if (table[i].level == level && table[i].option == option && (table[i].on & kind))
            return &table[i];
    return NULL;
}

// The values set, on the socket. One lock for them all: nobody sets options in
// a loop, and the readers on the receive path look at sock->socket.wants.
static lock_t kept_lock = LOCK_INITIALIZER;

// SO_COOKIE: the last number given out.
static _Atomic int64_t next_cookie;

static struct sockopt_kept *kept_find_locked(const struct fd *sock, dword_t level, dword_t option) {
    for (unsigned i = 0; i < sock->socket.kept_count; i++)
        if (sock->socket.kept[i].level == level && sock->socket.kept[i].option == option)
            return &sock->socket.kept[i];
    return NULL;
}

// What a receive has to add to its messages (enum sock_wants, sock_internal.h).
static void note_wanted_locked(struct fd *sock, dword_t level, dword_t option, int64_t value) {
    static const struct { dword_t level, option, bit; } wanted[] = {
        {SOL_SOCKET_, SO_PASSPIDFD_, SOCK_WANTS_PIDFD},
        {SOL_SOCKET_, SO_RCVMARK_, SOCK_WANTS_MARK},
        {IPPROTO_IP, IP_RECVORIGDSTADDR_, SOCK_WANTS_DST4},
        {IPPROTO_IPV6, IPV6_RECVORIGDSTADDR_, SOCK_WANTS_DST6},
        {IPPROTO_IP, IP_PKTINFO_, SOCK_WANTS_PKTINFO4},
        {IPPROTO_IP, IP_RECVTTL_, SOCK_WANTS_TTL},
        {IPPROTO_IPV6, IPV6_RECVPKTINFO_, SOCK_WANTS_PKTINFO6},
        {IPPROTO_IPV6, IPV6_2292PKTINFO_, SOCK_WANTS_OLD_PKTINFO6},
        {IPPROTO_IPV6, IPV6_RECVHOPLIMIT_, SOCK_WANTS_HOPS6},
        {IPPROTO_IPV6, IPV6_2292HOPLIMIT_, SOCK_WANTS_OLD_HOPS6},
        {IPPROTO_TCP, TCP_INQ_, SOCK_WANTS_INQ},
        {SOL_SOCKET_, SO_TIMESTAMP_, SOCK_WANTS_STAMP},
        {SOL_SOCKET_, SO_TIMESTAMPNS_, SOCK_WANTS_STAMPNS},
        {SOL_SOCKET_, SO_TIMESTAMP_NEW_, SOCK_WANTS_STAMP_NEW},
        {SOL_SOCKET_, SO_TIMESTAMPNS_NEW_, SOCK_WANTS_STAMPNS_NEW},
        {IPPROTO_UDP, UDP_SEGMENT_, SOCK_WANTS_SEGMENT},
        {IPPROTO_UDP, UDP_CORK_, SOCK_WANTS_CORK},
    };
    for (size_t i = 0; i < sizeof(wanted) / sizeof(wanted[0]); i++) {
        if (wanted[i].level != level || wanted[i].option != option)
            continue;
        if (value != 0)
            sock->socket.wants |= wanted[i].bit;
        else
            sock->socket.wants &= ~wanted[i].bit;
    }
}

int sockopt_keep(struct fd *sock, dword_t level, dword_t option, int64_t value) {
    int err = 0;
    lock(&kept_lock, 0);
    struct sockopt_kept *k = kept_find_locked(sock, level, option);
    if (k == NULL) {
        struct sockopt_kept *more = NULL;
        if (sock->socket.kept_count < SOCKOPT_KEPT_MAX)
            more = realloc(sock->socket.kept, (sock->socket.kept_count + 1) * sizeof(*more));
        if (more != NULL) {
            sock->socket.kept = more;
            k = &more[sock->socket.kept_count++];
            k->level = level;
            k->option = option;
        } else {
            err = _ENOBUFS;
        }
    }
    if (k != NULL) {
        k->value = value;
        note_wanted_locked(sock, level, option, value);
    }
    unlock(&kept_lock);
    return err;
}

bool sockopt_kept_value(struct fd *sock, dword_t level, dword_t option, int64_t *value) {
    lock(&kept_lock, 0);
    struct sockopt_kept *k = kept_find_locked(sock, level, option);
    if (k != NULL)
        *value = k->value;
    unlock(&kept_lock);
    return k != NULL;
}

unsigned sockopt_kept_list(struct fd *sock, struct sockopt_kept out[SOCKOPT_KEPT_MAX]) {
    lock(&kept_lock, 0);
    unsigned count = sock->socket.kept_count;
    if (count != 0)
        memcpy(out, sock->socket.kept, count * sizeof(*out));
    unlock(&kept_lock);
    return count;
}

void sockopt_kept_inherit(struct fd *from, struct fd *to) {
    struct sockopt_kept kept[SOCKOPT_KEPT_MAX];
    unsigned count = sockopt_kept_list(from, kept);
    for (unsigned i = 0; i < count; i++)
        // (A cookie is one socket's name.)
        if (kept[i].level != SOL_SOCKET_ || kept[i].option != SO_COOKIE_)
            (void) sockopt_keep(to, kept[i].level, kept[i].option, kept[i].value);
}

void sockopt_kept_restore(struct fd *sock, const struct sockopt_kept *kept, unsigned count) {
    for (unsigned i = 0; i < count && i < SOCKOPT_KEPT_MAX; i++) {
        (void) sockopt_keep(sock, kept[i].level, kept[i].option, kept[i].value);
        if (kept[i].level == SOL_SOCKET_ && kept[i].option == SO_COOKIE_) {
            int64_t seen = atomic_load(&next_cookie);
            while (seen < kept[i].value && !atomic_compare_exchange_weak(&next_cookie, &seen, kept[i].value))
                ;
        }
    }
    for (unsigned i = 0; i < count && i < SOCKOPT_KEPT_MAX; i++)
        sockopt_host_apply(sock, kept[i].level, kept[i].option, kept[i].value);
}

void sockopt_kept_free(struct fd *sock) {
    free(sock->socket.kept);
    sock->socket.kept = NULL;
    sock->socket.kept_count = 0;
}

void sockopt_host_tell_v6(struct fd *sock) {
    const unsigned wants = sock->socket.wants;
    const int info = (wants & (SOCK_WANTS_PKTINFO6 | SOCK_WANTS_OLD_PKTINFO6 | SOCK_WANTS_DST6 |
                SOCK_WANTS_PKTINFO4 | SOCK_WANTS_DST4)) != 0;
    const int hops = (wants & (SOCK_WANTS_HOPS6 | SOCK_WANTS_OLD_HOPS6)) != 0;
    (void) setsockopt(sock->real_fd, IPPROTO_IPV6, sock_opt_to_real(IPV6_RECVPKTINFO_, IPPROTO_IPV6), &info, sizeof(info));
    (void) setsockopt(sock->real_fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &hops, sizeof(hops));
}

// What a socket's options have the host do, once they are set: on the way in,
// and again on the host socket a checkpoint restore made.
void sockopt_host_apply(struct fd *sock, dword_t level, dword_t option, int64_t value) {
    if (sock->real_fd < 0 || sock->socket.net_emul_icmp || (sock->socket.net_emul && level != IPPROTO_UDP))
        return;
    int host = 0;
    if (level == IPPROTO_UDP && option == UDP_CORK_) {
        if (value == 0)
            udp_uncork(sock);
    } else if (level == IPPROTO_TCP && option == TCP_NOTSENT_LOWAT_) {
#ifdef TCP_NOTSENT_LOWAT
        // To Linux 0 is the system's own limit, which is none, and so is
        // anything over 2 GB.
        host = value > 0 ? (int) value : 0;
        (void) setsockopt(sock->real_fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &host, sizeof(host));
#endif
    } else if (level == IPPROTO_IP && option == IP_MTU_DISCOVER_) {
        // IP_PMTUDISC_DO and _PROBE: never in fragments. QUIC finds out how
        // large a datagram gets through by sending one that must not be cut.
#ifdef IP_DONTFRAG
        host = value == 2 || value == 3;
        if (sock->socket.type == SOCK_DGRAM_)
            (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_DONTFRAG, &host, sizeof(host));
#endif
    } else if (level == IPPROTO_IPV6 && (option == IPV6_MTU_DISCOVER_ || option == IPV6_DONTFRAG_)) {
#ifdef __APPLE__
        host = option == IPV6_DONTFRAG_ ? value != 0 : value == 2 || value == 3;
        if (sock->socket.type == SOCK_DGRAM_)
            (void) setsockopt(sock->real_fd, IPPROTO_IPV6, 62 /* IPV6_DONTFRAG */, &host, sizeof(host));
#endif
    } else if (level == IPPROTO_IP && sock->socket.domain == AF_INET6_) {
        // The host tells an IPv6 socket of its IPv4 datagrams in IPv6's terms;
        // recvmsg puts it in IPv4's.
        if (option == IP_PKTINFO_ || option == IP_RECVORIGDSTADDR_)
            sockopt_host_tell_v6(sock);
    } else if (level == IPPROTO_IP && option == IP_RECVORIGDSTADDR_ && value != 0) {
        // The host says where a datagram was sent to in its packet
        // information; recvmsg makes this option's message of that, and
        // passes the other on only if it too was asked for.
#ifdef IP_RECVPKTINFO
        host = 1;
        (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_RECVPKTINFO, &host, sizeof(host));
#elif defined(__linux__)
        host = 1;
        (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_PKTINFO, &host, sizeof(host));
#endif
    } else if (level == IPPROTO_IPV6 && (option == IPV6_RECVORIGDSTADDR_ || option == IPV6_2292PKTINFO_ ||
                option == IPV6_2292HOPLIMIT_)) {
        sockopt_host_tell_v6(sock);
    } else if (level == SOL_SOCKET_ && (option == SO_TIMESTAMP_NEW_ || option == SO_TIMESTAMPNS_NEW_ ||
                option == SO_TIMESTAMPNS_)) {
        host = (sock->socket.wants & SOCK_WANTS_ANY_STAMP) != 0;
        (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_TIMESTAMP, &host, sizeof(host));
    }
}

static int32_t int_at(const char *value) {
    int32_t v;
    memcpy(&v, value, sizeof(v));
    return v;
}

// Levels a socket of this kind has nothing at: 0, or the error Linux gives.
// It is not the same for a set and a get, nor for IPv4 and IPv6.
static int level_missing(unsigned kind, dword_t level, bool get) {
    unsigned on;
    switch (level) {
        case IPPROTO_IP: on = INET_; break;
        case IPPROTO_IPV6: on = V6_; break;
        case IPPROTO_TCP: on = TCP_; break;
        case IPPROTO_UDP: on = UDP_; break;
        case SOL_NETLINK_: on = NL; break;
        default: return 0;
    }
    if (kind == 0 || (kind & on))
        return 0;
    if (kind & LO)
        return _EOPNOTSUPP;
    return get && !(kind & (NL | V6_ | PK)) ? _EOPNOTSUPP : _ENOPROTOOPT;
}

// IP_MULTICAST_IF and IPV6_MULTICAST_IF, on a datagram socket: the interface
// multicast leaves by. Linux names it by an address of ours or by its index.
static int set_multicast_if(struct fd *sock, dword_t level, const char *value, dword_t value_len) {
    if (value_len < sizeof(int32_t))
        return _EINVAL;
    bool host = sock->real_fd >= 0 && !sock->socket.net_emul;
    int32_t v = int_at(value);
    const bool emul = sock_net_private_inet(sock);
    if (level == IPPROTO_IPV6) {
        unsigned index = (unsigned) v;
        if (index != 0 && (emul ? index != NET_NS_LO_INDEX && net_vif_get(sock->socket.net_ns, v, NULL, NULL) < 0 : !net_main_has_index(index)))
            return _ENODEV;
        if (host)
            (void) setsockopt(sock->real_fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, sizeof(index));
        return sockopt_keep(sock, level, IPV6_MULTICAST_IF_, v);
    }
    // struct in_addr, or struct ip_mreq(n): a group, an address and an index.
    // Tried on the host and no more: systemd-resolved gives up on the link,
    // and then on every link, when this fails.
    if (value_len >= 8)
        v = int_at(value + 4);
    // By a link of our own?
    const int ours = sock_mcast_set_link(sock, value_len >= 12 ? (uint32_t) int_at(value + 8) : 0, (uint32_t) v);
    if (emul && ours < 0)
        return ours;
    if (sock->socket.mcast_if != 0)
        return sockopt_keep(sock, level, IP_MULTICAST_IF_, v);
    if (host && value_len >= 12 && int_at(value + 8) != 0) {
        struct ip_mreqn by_index = {.imr_ifindex = int_at(value + 8)};
        (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_MULTICAST_IF, &by_index, sizeof(by_index));
    } else if (host) {
        struct in_addr by_addr = {.s_addr = (in_addr_t) v};
        (void) setsockopt(sock->real_fd, IPPROTO_IP, IP_MULTICAST_IF, &by_addr, sizeof(by_addr));
    }
    return sockopt_keep(sock, level, IP_MULTICAST_IF_, v);
}

// IPV6_ADDR_PREFERENCES: three choices in one word, each kept unless named.
static int set_addr_preferences(struct fd *sock, dword_t v) {
    enum { TMP = 1, PUBLIC = 2, COA = 4, CGA = 8, EITHER = 0x100, HOME = 0x400, NONCGA = 0x800 };
    dword_t which = v & (TMP | PUBLIC | EITHER);
    if ((which & (which - 1)) != 0 || (v & (COA | HOME)) == (COA | HOME) || (v & (CGA | NONCGA)) == (CGA | NONCGA))
        return _EINVAL;
    int64_t old = EITHER | HOME;
    (void) sockopt_kept_value(sock, IPPROTO_IPV6, IPV6_ADDR_PREFERENCES_, &old);
    if (which == 0)
        which = (dword_t) old & (TMP | PUBLIC | EITHER);
    dword_t home = v & (COA | HOME);
    if (home == 0)
        home = (dword_t) old & (COA | HOME);
    return sockopt_keep(sock, IPPROTO_IPV6, IPV6_ADDR_PREFERENCES_, which | home);
}

static bool net_capable(struct fd *sock) {
    struct user_namespace *ns = sock->socket.net_ns != NULL ? sock->socket.net_ns->user_ns : NULL;
    return ns_capable(ns, CAP_NET_RAW_) || ns_capable(ns, CAP_NET_ADMIN_);
}

bool sockopt_table_set(struct fd *sock, dword_t level, dword_t option,
        const char *value, dword_t value_len, int *res) {
    unsigned kind = sock_kind(sock);
    bool short_int = value_len < sizeof(int32_t);
    if ((*res = level_missing(kind, level, false)) != 0)
        return true;
    if (level == SOL_SOCKET_) {
        switch (option) {
            case SO_COOKIE_: case SO_MEMINFO_: case SO_PEERPIDFD_: case SO_PEERNAME_: case SO_PEERGROUPS_:
                *res = short_int ? _EINVAL : _ENOPROTOOPT;
                return true;
            case SO_LOCK_FILTER_: {
                int64_t locked = 0;
                (void) sockopt_kept_value(sock, level, option, &locked);
                *res = short_int ? _EINVAL : locked && int_at(value) == 0 ? _EPERM :
                    sockopt_keep(sock, level, option, int_at(value) != 0);
                return true;
            }
            case SO_MAX_PACING_RATE_: {
                // A rate in bytes a second, or none: all ones.
                uint64_t rate;
                if (short_int) {
                    *res = _EINVAL;
                    return true;
                }
                if (value_len >= sizeof(rate))
                    memcpy(&rate, value, sizeof(rate));
                else
                    rate = int_at(value) == -1 ? UINT64_MAX : (uint32_t) int_at(value);
                *res = sockopt_keep(sock, level, option, (int64_t) rate);
                return true;
            }
            case SO_TXTIME_: {
                // struct sock_txtime: a clock and two flags. The time itself
                // comes with each message and is for a queueing discipline
                // that waits for it; without one, on Linux too, a message
                // goes when it is sent.
                uint32_t v[2];
                if (value_len != sizeof(v)) {
                    *res = _EINVAL;
                    return true;
                }
                memcpy(v, value, sizeof(v));
                if ((v[1] & ~3u) != 0)
                    *res = _EINVAL;
                else if (v[0] != CLOCK_MONOTONIC_ && !net_capable(sock))
                    *res = _EPERM;
                else
                    *res = sockopt_keep(sock, level, option, (int64_t) ((uint64_t) v[1] << 32 | v[0]));
                return true;
            }
            case SO_TIMESTAMP_NEW_: case SO_TIMESTAMPNS_NEW_: case SO_TIMESTAMPNS_: case SO_TIMESTAMP_: {
                // One setting with four names: microseconds or nanoseconds,
                // in the ABI's own struct or the 64-bit one, and the last
                // asked for is the one.
                static const byte_t all[] = {SO_TIMESTAMP_, SO_TIMESTAMPNS_, SO_TIMESTAMP_NEW_, SO_TIMESTAMPNS_NEW_};
                if (short_int) {
                    *res = _EINVAL;
                    return true;
                }
                for (unsigned i = 0; i < sizeof(all); i++)
                    if (all[i] != option)
                        (void) sockopt_keep(sock, level, all[i], 0);
                *res = sockopt_keep(sock, level, option, int_at(value) != 0);
                sockopt_host_apply(sock, level, SO_TIMESTAMPNS_, 0);
                return true;
            }
        }
    }
    if (level == IPPROTO_IP && option == 4 /* IP_OPTIONS */ && (kind & INET_)) {
        // None, or none but padding.
        *res = 0;
        for (dword_t i = 0; i < value_len && *res == 0; i++)
            if (value[i] != 0)
                *res = _ENOPROTOOPT;
        return true;
    }
    if ((level == IPPROTO_IP && option == IP_MULTICAST_IF_) ||
            (level == IPPROTO_IPV6 && option == IPV6_MULTICAST_IF_)) {
        *res = !(kind & TCP_) ? set_multicast_if(sock, level, value, value_len) :
            level == IPPROTO_IP ? _EINVAL : _ENOPROTOOPT;
        return true;
    }
    // -1 is the system's own.
    if (level == IPPROTO_IP && !short_int && int_at(value) == -1 && (kind & (V6_ | EM)) &&
            (option == IP_TTL_ || (option == IP_MULTICAST_TTL_ && !(kind & TCP_)))) {
        *res = sockopt_keep(sock, level, option, option == IP_TTL_ ? 64 : 1);
        return true;
    }
    if (level == IPPROTO_IPV6 && option == IPV6_ADDR_PREFERENCES_ && (kind & V6_)) {
        *res = short_int ? _EINVAL : set_addr_preferences(sock, (dword_t) int_at(value));
        return true;
    }
    if (level == IPPROTO_IPV6 && option == IPV6_MTU_ && (kind & V6_)) {
        *res = short_int || (int_at(value) != 0 && int_at(value) < 1280) ? _EINVAL :
            sockopt_keep(sock, level, option, int_at(value));
        return true;
    }
    if ((level == IPPROTO_IP && option == IP_UNICAST_IF_ && (kind & INET_)) ||
            (level == IPPROTO_IPV6 && option == IPV6_UNICAST_IF_ && (kind & V6_))) {
        // An interface's index, in network order.
        if (value_len != sizeof(int32_t)) {
            *res = _EINVAL;
            return true;
        }
        uint32_t index = ntohl((uint32_t) int_at(value));
        *res = index != 0 && !net_main_has_index(index) ? _EADDRNOTAVAIL :
            sockopt_keep(sock, level, option, int_at(value));
        return true;
    }

    const struct opt_row *row = find_row(sock, level, option);
    if (row == NULL)
        return false;
    // At the IP level one byte is a number too; elsewhere it is no int.
    int64_t v;
    if (!short_int)
        v = int_at(value);
    else if (level == IPPROTO_IP)
        v = value_len != 0 ? (byte_t) value[0] : 0;
    else {
        *res = level == IPPROTO_IPV6 && row->rule == READ_ONLY ? (int) row->lo : _EINVAL;
        return true;
    }
    *res = 0;
    // (The two congestion bits are the connection's own.)
    if (level == IPPROTO_IP && option == IP_TOS_ && (kind & TCP_))
        v &= ~(int64_t) 3;
    switch (row->rule) {
        case FLAG: v = v != 0; break;
        case RANGE: if (v < row->lo || v > row->hi) *res = _EINVAL; break;
        case ZERO: return true;
        case READ_ONLY: *res = (int) row->lo; break;
        case NOT_ON: if (v != 0) *res = _ENOPROTOOPT; break;
    }
    if (level == SOL_SOCKET_ && option == 73 && v < 0)
        *res = _EINVAL;
    if (*res == 0 && row->net_cap && v != 0 && !net_capable(sock))
        *res = _EPERM;
    if (*res == 0)
        *res = sockopt_keep(sock, level, option, v);
    if (*res == 0)
        sockopt_host_apply(sock, level, option, v);
    return true;
}

// A get. `out` has room for 64 bytes; *out_len is the option's own size.
bool sockopt_table_get(struct fd *sock, dword_t level, dword_t option,
        void *out, dword_t *out_len, int *res) {
    unsigned kind = sock_kind(sock);
    int64_t v = 0;
    *out_len = sizeof(int32_t);
    if ((*res = level_missing(kind, level, true)) != 0)
        return true;
    if (level == SOL_SOCKET_) {
        switch (option) {
            case SO_COOKIE_: {
                // A number no other socket has had, made when first asked for.
                *out_len = sizeof(v);
                if (!sockopt_kept_value(sock, level, option, &v)) {
                    v = atomic_fetch_add(&next_cookie, 1) + 1;
                    (void) sockopt_keep(sock, level, option, v);
                    (void) sockopt_kept_value(sock, level, option, &v);
                }
                memcpy(out, &v, sizeof(v));
                return true;
            }
            case SO_MAX_PACING_RATE_:
            case SO_TXTIME_:
                v = option == SO_MAX_PACING_RATE_ ? -1 : 0;
                *out_len = sizeof(v);
                (void) sockopt_kept_value(sock, level, option, &v);
                memcpy(out, &v, sizeof(v));
                return true;
            case SO_TIMESTAMP_NEW_:
                // On Linux nanoseconds are on top of microseconds, and only
                // the older pair says which.
                (void) sockopt_kept_value(sock, level, SO_TIMESTAMPNS_NEW_, &v);
                if (v == 0)
                    (void) sockopt_kept_value(sock, level, option, &v);
                goto say_int;
            case SO_LOCK_FILTER_:
            case SO_TIMESTAMP_: case SO_TIMESTAMPNS_: case SO_TIMESTAMPNS_NEW_:
                (void) sockopt_kept_value(sock, level, option, &v);
                goto say_int;
        }
    }
    if (level == IPPROTO_IP && option == 4 && (kind & INET_)) {
        *out_len = 0;
        return true;
    }
    if (level == IPPROTO_IPV6 && option == IPV6_ADDR_PREFERENCES_ && (kind & V6_)) {
        v = 0x500;
        (void) sockopt_kept_value(sock, level, option, &v);
        goto say_int;
    }
    if ((level == IPPROTO_IP && (option == IP_UNICAST_IF_ || option == IP_MULTICAST_IF_) && (kind & INET_)) ||
            (level == IPPROTO_IPV6 && (option == IPV6_UNICAST_IF_ || (option == IPV6_MULTICAST_IF_)) && (kind & V6_))) {
        (void) sockopt_kept_value(sock, level, option, &v);
        goto say_int;
    }
    if (level == IPPROTO_IP && option == 52 /* IP_PROTOCOL */ && (kind & INET_)) {
        v = (kind & (R4 | R6)) ? sock->socket.protocol : 0;
        goto say_int;
    }
    if (level == IPPROTO_TCP && option == TCP_KEEPCNT_ && (kind & TCP_)) {
        v = sysctl_get(&sysctl_tcp_keepalive_probes); // the host's own is another
        (void) sockopt_kept_value(sock, level, option, &v);
        goto say_int;
    }
    if (level == IPPROTO_TCP && option == TCP_TIMESTAMP_ && (kind & TCP_)) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        v = (int64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000;
        goto say_int;
    }

    const struct opt_row *row = find_row(sock, level, option);
    if (row == NULL)
        return false;
    *out_len = row->width;
    if (row->width == 0) {
        *res = (int) row->def;
        return true;
    }
    v = row->def;
    if (row->rule != ZERO && row->rule != READ_ONLY)
        (void) sockopt_kept_value(sock, level, option, &v);
    if (level == IPPROTO_TCP && option == 17)
        v = 0; // taken, and forgotten: Linux dropped the mechanism
    if (level == SOL_SOCKET_ && option == SO_TXREHASH_ && v < 0)
        v = 1;
say_int:;
    int32_t say = (int32_t) v;
    memcpy(out, &say, sizeof(say));
    return true;
}
