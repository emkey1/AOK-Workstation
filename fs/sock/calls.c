#include "fs/fasync.h"
#include "fs/sock/sock_internal.h"
#include "fs/net_packet.h"
#include "fs/net_fwd.h"
#include "fs/net_stack.h"
#include "kernel/anonfd_ckpt.h"
#include "platform/platform.h"

// Consumes SOCK_FD, the host socket, whatever happens: on success it belongs
// to the new descriptor, and on failure it is closed here. A failed f_install
// (EMFILE: the process is at RLIMIT_NOFILE) already closes it -- fd_close runs
// sock_close -- and every caller used to close it again, so a second close hit
// a host descriptor number another thread may already have been given.
static fd_t sock_fd_create(int sock_fd, int domain, int type, int protocol) {
    struct fd *fd = sock_fd_adopt(sock_fd, domain, type, protocol);
    if (fd == NULL) {
        close(sock_fd);
        return _ENOMEM;
    }
    return f_install(fd, type & ~SOCKET_TYPE_MASK);
}

// What /proc/sys/net has been set to that a new socket starts with
// (kernel/sysctl.h), where it is not what the host's socket starts with.
static void sock_apply_sysctls(int sock, int domain, int type, int protocol) {
    if (domain == AF_INET6_ && sysctl_bindv6only()) {
        int on = 1;
        (void) setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    }
    if ((domain != AF_INET_ && domain != AF_INET6_) || (type & SOCKET_TYPE_MASK) != SOCK_STREAM_ ||
            (protocol != 0 && protocol != IPPROTO_TCP))
        return;
#if defined(TCP_KEEPALIVE)
    const int idle = TCP_KEEPALIVE;
#else
    const int idle = TCP_KEEPIDLE;
#endif
    int time = (int) sysctl_get(&sysctl_tcp_keepalive_time);
    int intvl = (int) sysctl_get(&sysctl_tcp_keepalive_intvl);
    int probes = (int) sysctl_get(&sysctl_tcp_keepalive_probes);
    if (time != 7200)
        (void) setsockopt(sock, IPPROTO_TCP, idle, &time, sizeof(time));
    if (intvl != 75)
        (void) setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    if (probes != 9)
        (void) setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof(probes));
}

// Test hook: pretend the host denied AF_UNIX SOCK_SEQPACKET the way the iOS
// app sandbox does (EPERM), so that refusal's path through the STREAM
// fallback can be exercised on the CLI. (macOS itself refuses the type with
// EPROTONOSUPPORT -- measured -- so the fallback runs there regardless; this
// only changes which errno it falls back from.) Set
// ISH_FORCE_SEQPACKET_EPERM=1 in the environment to enable.
bool seqpacket_denied_by_host(int domain, int type, int protocol) {
    static int forced = -1;
    if (forced < 0)
        forced = getenv("ISH_FORCE_SEQPACKET_EPERM") != NULL;
    return forced && domain == AF_LOCAL_ &&
        (type & SOCKET_TYPE_MASK) == SOCK_SEQPACKET_ && protocol == 0;
}

// socket() for a guest (domain, type, protocol), with the SEQPACKET-over-STREAM
// fallback socket() itself uses. A checkpoint's rebuild used to call socket()
// bare, so on iOS -- whose sandbox refuses AF_UNIX SOCK_SEQPACKET with EPERM --
// udevd's control socket could not be made again and came back hung up.
int sock_host_socket(int domain, int type, int protocol,
                            int real_domain, int real_type) {
    int sock;
    if (seqpacket_denied_by_host(domain, type, protocol)) {
        sock = -1;
        errno = EPERM;
    } else {
        sock = socket(real_domain, real_type, protocol);
    }
#if defined(__APPLE__)
    if (sock < 0 && unix_seqpacket_fallback_needed(domain, type, protocol, errno))
        sock = socket(real_domain, SOCK_STREAM, protocol);
#endif
    return sock;
}

bool unix_seqpacket_fallback_needed(int domain, int type, int protocol, int err) {
    if (domain != AF_LOCAL_)
        return false;
    if ((type & SOCKET_TYPE_MASK) != SOCK_SEQPACKET_)
        return false;
    if (protocol != 0)
        return false;
    switch (err) {
        case EPROTONOSUPPORT:
        case EPROTOTYPE:
        case ESOCKTNOSUPPORT:
        case EOPNOTSUPP:
        // iOS's app sandbox denies AF_UNIX SOCK_SEQPACKET creation outright
        // with EPERM, where macOS answers EPROTONOSUPPORT -- seen as
        // systemd-udevd fatally failing to create /run/udev/control on
        // device ("Failed to create socket: Operation not permitted"),
        // never hitting this fallback since EPERM wasn't in the allowlist.
        // Either way the socket is a host stream, and the message
        // boundaries SEQPACKET promises are ours to keep: see
        // struct unix_seqpacket_hdr.
        case EPERM:
            return true;
        default:
            return false;
    }
}

// The kernel's half of a socket in a private network namespace: a TCP or UDP one,
// whose host socket is of the unix family, or an ICMP one, fed through a pair.
struct fd *sock_net_private_new(int domain, int type, int protocol, bool icmp) {
    int size = 262144;
    if (icmp) {
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0)
            return ERR_PTR(errno_map());
        (void) setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
        (void) setsockopt(pair[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
        struct fd *fd = sock_fd_adopt(pair[0], domain, type, protocol);
        if (fd == NULL) {
            close(pair[0]);
            close(pair[1]);
            return ERR_PTR(_ENOMEM);
        }
        fd->socket.net_emul = true;
        fd->socket.net_emul_icmp = true;
        fd->socket.net_emul_icmp_fd = pair[1];
        fd->socket.net_emul_icmp_from = calloc(1, sizeof(*fd->socket.net_emul_icmp_from));
        net_emul_icmp_open(fd);
        return fd;
    }
    int sock = socket(AF_UNIX, (type & SOCKET_TYPE_MASK) == SOCK_STREAM_ ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (sock < 0)
        return ERR_PTR(errno_map());
    // Room for a datagram as large as UDP's, and a stream buffer
    // like TCP's rather than a unix socket's 8K.
    (void) setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    (void) setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    struct fd *fd = sock_fd_adopt(sock, domain, type, protocol);
    if (fd == NULL) {
        close(sock);
        return ERR_PTR(_ENOMEM);
    }
    fd->socket.net_emul = true;
    fd->socket.net_emul_v6only = domain == AF_INET6_ && sysctl_bindv6only();
    return fd;
}

int_t sys_socket(dword_t domain, dword_t type, dword_t protocol) {
    STRACE("socket(%d, %d, %d)", domain, type, protocol);
    if (domain == AF_NETLINK_) {
        int socket_type = type & SOCKET_TYPE_MASK;
        if (protocol != NETLINK_ROUTE_ &&
                protocol != NETLINK_SOCK_DIAG_ &&
                protocol != NETLINK_KOBJECT_UEVENT_ &&
                protocol != NETLINK_AUDIT_ &&
                protocol != NETLINK_NETFILTER_ &&
                protocol != NETLINK_GENERIC_)
            return _EPROTONOSUPPORT;
        if (socket_type != SOCK_RAW_ && socket_type != SOCK_DGRAM_)
            return _EINVAL;
        struct fd *fd = adhoc_fd_create(&socket_fdops);
        if (fd == NULL)
            return _ENOMEM;
        fd->stat.mode = S_IFSOCK | 0777;
        // Same ownership as the socket() path above: the creator's, not root's.
        fd->stat.uid = current->fsuid;
        fd->stat.gid = current->fsgid;
    // fd->type is set by generic_open for path-opened files; a socket() fd
    // never goes through that, so it was left 0 and every S_ISSOCK(fd->type)
    // test in the tree read false for an actual socket -- including the poll
    // layer's, which needs it to tell a half-close from a hangup, and the
    // inotify close notification, which Linux does not emit for sockets.
    fd->type = S_IFSOCK;
        fd->real_fd = -1;
        fd->socket.domain = domain;
        fd->socket.type = socket_type;
        fd->socket.protocol = protocol;
        sock_init_emulation_defaults(fd);
        fd->socket.netlink_port_id = netlink_next_port_id();
        fd->socket.net_ns = net_ns_retain(current_net_ns());
        fd->socket.landlock = landlock_retain(landlock_current());
        // What the host's interfaces do is no news in a private network
        // namespace, which has none of them.
        if (fd->socket.net_ns == NULL)
            netlink_notify_register(fd);
        return f_install(fd, type & ~SOCKET_TYPE_MASK);
    }
    if (domain == PF_PACKET_) {
        struct fd *fd;
        const int err = packet_socket(type, protocol, &fd);
        return err < 0 ? err : f_install(fd, type & ~SOCKET_TYPE_MASK);
    }
    // Three different failures were all reported as EINVAL, and a program
    // probing for what this kernel supports could not tell them apart. Linux
    // is specific, and the distinction is the point of having these errnos:
    //   an address family that does not exist   -> EAFNOSUPPORT
    //   a type that is not a socket type at all -> EINVAL
    //   a protocol the family/type cannot speak -> EPROTONOSUPPORT
    //
    // The AF_UNIX normalisation is Linux's unix_create: protocol 0 and PF_UNIX
    // (1) are both accepted, anything else is EPROTONOSUPPORT. Without it
    // socket(AF_UNIX, SOCK_STREAM, 1) failed, and libraries do write that.
    // socketpair() below gets the same treatment -- it shares __sock_create on
    // Linux, so it shares the rules.
    int real_domain = sock_family_to_real(domain);
    if (real_domain < 0)
        return _EAFNOSUPPORT;
    // Both halves of the type word: the low bits name a socket type, the high
    // bits are SOCK_NONBLOCK/SOCK_CLOEXEC and nothing else. Linux checks the
    // flag half first, which is why socket(AF_INET, 99, 0) is EINVAL even
    // though 99 & SOCK_TYPE_MASK is a perfectly good type.
    if (type & ~(SOCKET_TYPE_MASK | SOCK_NONBLOCK_ | SOCK_CLOEXEC_))
        return _EINVAL;
    switch (type & SOCKET_TYPE_MASK) {
        case SOCK_STREAM_: case SOCK_DGRAM_:
        case SOCK_RAW_: case SOCK_SEQPACKET_:
            break;
        default:
            return _EINVAL;
    }
    if (domain == PF_LOCAL_) {
        if (protocol != 0 && protocol != PF_LOCAL_)
            return _EPROTONOSUPPORT;
        protocol = 0;
    }
    int real_type = sock_type_to_real(type, protocol);
    if (real_type < 0)
        return _EPROTONOSUPPORT;

    // A raw socket needs CAP_NET_RAW over the network namespace it is made in,
    // asked after the type and protocol are known to be good (Linux's
    // inet_create). Nothing asked in the machine's own, and the host does not
    // mind, so any user could open one. ping needs none: an ICMP datagram
    // socket is anyone's.
    if ((type & SOCKET_TYPE_MASK) == SOCK_RAW_ && (domain == AF_INET_ || domain == AF_INET6_) &&
            !ns_capable(current_net_ns() != NULL ? current_net_ns()->user_ns : NULL, CAP_NET_RAW_))
        return _EPERM;

    // this hack makes mtr work
    if (type == SOCK_RAW_ && protocol == IPPROTO_RAW)
        protocol = IPPROTO_ICMP;

    // In a private network namespace a TCP or UDP socket carries the
    // namespace's own loopback traffic and nothing else, over a host socket
    // that is not the host's network at all (see "Loopback in a private
    // network namespace"). Raw and ICMP sockets stay what they are, and stay
    // shut in by the gates.
    int plain_type = type & SOCKET_TYPE_MASK;
    bool net_emul = current_net_ns() != NULL && (domain == AF_INET_ || domain == AF_INET6_) &&
        ((plain_type == SOCK_STREAM_ && (protocol == 0 || protocol == IPPROTO_TCP)) ||
         (plain_type == SOCK_DGRAM_ && (protocol == 0 || protocol == IPPROTO_UDP)));
    // An ICMP socket there: answered by the kernel, or by way of a tun (see
    // "ICMP on a private network namespace's loopback").
    bool net_icmp = current_net_ns() != NULL &&
        ((domain == AF_INET_ && protocol == IPPROTO_ICMP) || (domain == AF_INET6_ && protocol == IPPROTO_ICMPV6));
    if (plain_type == SOCK_DGRAM_ && !sysctl_ping_allowed() &&
            ((domain == AF_INET_ && protocol == IPPROTO_ICMP) || (domain == AF_INET6_ && protocol == IPPROTO_ICMPV6)))
        return _EACCES;
    if (net_emul || (net_icmp && (plain_type == SOCK_RAW_ || plain_type == SOCK_DGRAM_))) {
        struct fd *fd = sock_net_private_new((int) domain, (int) type, (int) protocol, net_icmp);
        return IS_ERR(fd) ? (int_t) PTR_ERR(fd) : f_install(fd, type & ~SOCKET_TYPE_MASK);
    }
    int sock;
    if (seqpacket_denied_by_host(domain, type, protocol)) {
        sock = -1;
        errno = EPERM;
    } else {
        sock = socket(real_domain, real_type, protocol);
    }
#if defined(__APPLE__)
    if (sock < 0 && unix_seqpacket_fallback_needed(domain, type, protocol, errno))
        sock = socket(real_domain, SOCK_STREAM, protocol);
#endif
    if (sock < 0)
        return errno_map();
    if (sock_debug_comm(current != NULL ? current->comm : NULL))
        fprintf(stderr, "ish-sock:socket-host pid=%d comm=%s domain=%d type=%d protocol=%d real=%d\n",
                current != NULL ? current->pid : -1,
                current != NULL ? current->comm : "?",
                domain, type, protocol, sock);

#ifdef __APPLE__
    if (domain == AF_INET_ && plain_type == SOCK_DGRAM_) {
        // in some cases, such as ICMP, datagram sockets on mac can default to
        // including the IP header like raw sockets
        int one = 1;
        setsockopt(sock, IPPROTO_IP, IP_STRIPHDR, &one, sizeof(one));
    }
#endif

    sock_apply_sysctls(sock, (int) domain, (int) type, (int) protocol);
    return sock_fd_create(sock, domain, type, protocol);
}

static void inode_release_if_exist(struct inode_data *inode) {
    if (inode != NULL)
        inode_release(inode);
}

// On failure returns NULL and sets *err to _EBADF (fd doesn't exist) or
// _ENOTSOCK (fd exists but isn't a socket), matching Linux's distinction.
struct fd *sock_getfd(fd_t sock_fd, int_t *err) {
    struct fd *sock = f_get(sock_fd);
    // (An O_PATH descriptor is not an open file, whatever it is of.)
    if (sock == NULL || (sock->flags & O_PATH_)) {
        *err = _EBADF;
        return NULL;
    }
    if (sock->ops != &socket_fdops) {
        *err = _ENOTSOCK;
        return NULL;
    }
    return sock;
}
// Releases whatever unix bind-name (inode-backed or abstract) `fd` currently
// holds and clears both fields, so a later re-release (e.g. a failed rebind
// followed by fd close) can't double-release the same name.
void release_unix_names(struct fd *fd) {
    // The name no longer has this socket behind it, so it no longer has a
    // type to refuse a connect for (unix_socket_get).
    if (fd->socket.unix_name_inode != NULL) {
        lock(&fd->socket.unix_name_inode->lock, 0);
        fd->socket.unix_name_inode->socket_type = 0;
        unlock(&fd->socket.unix_name_inode->lock);
    }
    inode_release_if_exist(fd->socket.unix_name_inode);
    fd->socket.unix_name_inode = NULL;
    free(fd->socket.unix_name_at);
    fd->socket.unix_name_at = NULL;
    if (fd->socket.unix_name_abstract != NULL) {
        unix_abstract_release(fd->socket.unix_name_abstract);
        fd->socket.unix_name_abstract = NULL;
    }
}

// A failed bind leaves the socket unbound: the name it took is given back, and
// it no longer reports -- to getsockname, or to a checkpoint -- a name it never
// got. sys_bind_common refuses a second bind before calling this, so the name
// dropped here is always the one this bind took.
static void unix_bind_failed(struct fd *sock) {
    release_unix_names(sock);
    sock->socket.unix_name_len = 0;
}

// Linux refuses a connection to a socket that is bound but not yet listening:
// the port is in the bound hash but not the listening one, so the SYN gets an
// RST and the client's connect() returns ECONNREFUSED immediately. Darwin
// silently DROPS that SYN instead, so the client retries and times out about
// eight seconds later. Measured on the host, in the CLI guest, and on the
// device with an external client and a listening control.
//
// What causes it is holding the port on the host in that state, so AOK stops
// holding it: a plain TCP bind() is validated with a throwaway socket and then
// remembered rather than applied, and the real host bind happens when the
// socket is about to become reachable -- at listen(), or at connect() where
// the bind is the source address.
//
// Validating with a probe keeps every existing bind() error exactly as it was.
// If the probe bind fails for any reason the caller falls through to the
// original path -- real host bind, NAT fallback for the loopback-alias and
// privileged-port cases, and the errno that produced -- so nothing about the
// hard cases changes. Only the case that would plainly have succeeded is
// deferred.
static bool sock_bind_should_defer(struct fd *sock, const void *addr) {
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_)
        return false;
    if (sock->socket.type != SOCK_STREAM_ || sock->real_fd < 0)
        return false;
    // Never a port-0 bind: the port is assigned BY the bind, and getsockname
    // has to report the assigned one straight away. Deferring would have it
    // answer 0, and nothing can connect blind to an ephemeral port anyway, so
    // there is nothing to gain.
    struct inet_bind_info want = {};
    if (!inet_bind_info_from_sockaddr((const struct sockaddr *) addr, &want))
        return false;
    return want.port != 0;
}

// Would this bind have succeeded? Answered on a socket of its own so the port
// is not left held. Returns true only when it plainly would.
static bool sock_bind_probe_ok(struct fd *sock, const void *addr, uint_t addr_len) {
    int probe = socket(sock_family_to_real(sock->socket.domain), SOCK_STREAM, 0);
    if (probe < 0)
        return false;
    // The reuse flags decide whether a bind conflicts, so the probe has to
    // carry the same ones or it answers a different question.
    int on = 0;
    socklen_t on_len = sizeof(on);
    if (getsockopt(sock->real_fd, SOL_SOCKET, SO_REUSEADDR, &on, &on_len) == 0 && on)
        setsockopt(probe, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
    on = 0; on_len = sizeof(on);
    if (getsockopt(sock->real_fd, SOL_SOCKET, SO_REUSEPORT, &on, &on_len) == 0 && on)
        setsockopt(probe, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
#ifdef IPV6_V6ONLY
    if (sock->socket.domain == AF_INET6_) {
        on = 0; on_len = sizeof(on);
        if (getsockopt(sock->real_fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, &on_len) == 0)
            setsockopt(probe, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    }
#endif
    bool ok = bind(probe, (const struct sockaddr *) addr, addr_len) == 0;
    close(probe);
    return ok;
}

// Hand a deferred bind to the host. Called when the socket is about to become
// reachable; a no-op for every other socket.
static int sock_bind_materialize(struct fd *sock) {
    if (!sock->socket.bind_deferred)
        return 0;
    // Never, in a private network namespace: see sock_net_private_bind.
    if (sock_net_private_inet(sock))
        return 0;
    sock->socket.bind_deferred = false;
    if (bind(sock->real_fd, (struct sockaddr *) sock->socket.deferred_addr,
                sock->socket.deferred_addr_len) < 0)
        // Somebody else took the port in the window. Narrow, and an honest
        // error here beats silently swallowing connections for eight seconds.
        return errno_map();
    return 0;
}

// Two UDP sockets that both have SO_REUSEADDR may bind one address and port
// on Linux (what an mDNS or SSDP listener relies on: several processes on
// 0.0.0.0:5353). Darwin wants SO_REUSEPORT on both for that and answers
// EADDRINUSE to SO_REUSEADDR alone. So a UDP socket bound with SO_REUSEADDR
// gets the host's SO_REUSEPORT too. Who may actually share is decided by
// sock_bound_inet_conflicts before the host is asked, by Linux's rule;
// getsockopt(SO_REUSEPORT) goes on reporting what the guest set.
static void sock_udp_reuseaddr_share(struct fd *sock) {
#ifdef SO_REUSEPORT
    if (sock->socket.type != SOCK_DGRAM_ || sock->real_fd < 0 || !sock->socket.reuseaddr)
        return;
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_)
        return;
    int on = 1;
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
}

// May a caller under Landlock rules about TCP ports use the one it names?
static int sock_landlock_tcp(struct fd *sock, bool is_bind, guest_addr_t addr, uint_t len) {
    if (landlock_current() == NULL || sock->socket.type != SOCK_STREAM_ ||
            (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_))
        return 0;
    char raw[128] = {0};
    if (len > sizeof(raw))
        return _EINVAL;
    if (user_read(addr, raw, len))
        return _EFAULT;
    return landlock_check_tcp(sock->socket.domain, is_bind, raw, len);
}

static void unix_listener_register(struct fd *sock);

// What is wrong with a guest's address before anything is made of it: a length
// that is none, and for an inet socket another family's address. `sending` is a
// message's destination, which may be of the other inet family where a connect's
// or a bind's may not.
//
// The family was looked at by what reads the address, which makes of it whatever
// it is: a TCP socket was bound to the name in a sockaddr_un, leaving the socket
// file there, and then told EADDRINUSE.
int sock_addr_refused(struct fd *sock, guest_addr_t addr, uint_t len, bool sending) {
    if ((int_t) len < 0 || len > sizeof(struct sockaddr_storage))
        return _EINVAL;
    bool v6 = sock->socket.domain == AF_INET6_;
    if ((sock->socket.domain != AF_INET_ && !v6) ||
            (sock->socket.type != SOCK_STREAM_ && sock->socket.type != SOCK_DGRAM_))
        return 0;
    if (len < sizeof(struct sockaddr_in_))
        return _EINVAL;
    uint16_t family;
    if (user_get(addr, family))
        return _EFAULT;
    if (family == (v6 ? AF_INET6_ : AF_INET_) || family == AF_UNSPEC)
        return 0;
    if (v6 && family == AF_INET_ && (sending || sock->socket.type == SOCK_DGRAM_))
        return 0;
    return v6 && sending ? _EINVAL : _EAFNOSUPPORT;
}

static int_t sys_bind_common(fd_t sock_fd, guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    STRACE("bind(%d, 0x%llx, %d)", sock_fd, (unsigned long long) sockaddr_addr, sockaddr_len);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    // A unix socket gets one name for its life: Linux's unix_bind answers a
    // second bind with EINVAL (u->addr is set), and an accepted socket shares
    // its listener's address, so it counts as bound too. Asked before any name
    // is taken, because taking one overwrites the reference that holds the
    // first -- which then could never be released. (Linux resolves a new PATH
    // first, so a path that exists or has no parent says EADDRINUSE or ENOENT
    // there, measured on 6.12; only a program binding a bound socket can tell.)
    // (Asking to be given one, with the family alone, is no error then.)
    bool autobind = false;
    if (sock->socket.domain == AF_LOCAL_ && sockaddr_len == sizeof(uint16_t)) {
        uint16_t family;
        if (user_get(sockaddr_addr, family))
            return _EFAULT;
        autobind = family == AF_LOCAL_;
    }
    if (sock->socket.domain == AF_LOCAL_ && sock->socket.unix_name_len != 0)
        return autobind ? 0 : _EINVAL;
    int denied = sock_landlock_tcp(sock, true, sockaddr_addr, sockaddr_len);
    if (denied < 0)
        return denied;
    denied = sock_addr_refused(sock, sockaddr_addr, sockaddr_len, false);
    if (denied < 0)
        return denied;
    if (sock->socket.domain == PF_PACKET_) {
        uint8_t at[sizeof(struct sockaddr_storage)] = {0};
        return user_read(sockaddr_addr, at, sockaddr_len) ? _EFAULT : packet_bind(sock, at, sockaddr_len);
    }
    struct sockaddr_max_ sockaddr;
    // For AF_LOCAL this takes the name: the socket node's inode (held in
    // socket.unix_name_inode) or the abstract entry, released when the socket
    // closes (release_unix_names).
    int err = autobind ? unix_autobind(sock, &sockaddr, &sockaddr_len) :
        sockaddr_read_bind(sockaddr_addr, &sockaddr, &sockaddr_len, sock);
    if (err < 0) {
        unix_bind_failed(sock);
        return err;
    }

    if (sock->socket.domain == AF_NETLINK_) {
        struct sockaddr_nl_ *addr = (struct sockaddr_nl_ *) &sockaddr;
        if (addr->nl_family != AF_NETLINK_)
            return _EINVAL;
        sock->socket.netlink_groups = addr->nl_groups;
        if (addr->nl_pid != 0)
            sock->socket.netlink_port_id = addr->nl_pid;
        return 0;
    }

    if (sock_net_private_inet(sock))
        return sock_net_private_bind(sock, &sockaddr, sockaddr_len);

    // CAP_NET_BIND_SERVICE: ports below 1024 (net.ipv4.ip_unprivileged_port_start)
    // are privileged on Linux. We had no
    // check at all, so uid 1000 could bind 127.0.0.1:80 or :53 and serve
    // guest-local traffic there -- and because the NAT fallback below rescues a
    // privileged-port bind the host refuses, it worked even though the host
    // itself would never allow it. Checked before the host bind so the fallback
    // only ever runs for a caller Linux would have permitted.
    if (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) {
        struct inet_bind_info want = {};
        if (inet_bind_info_from_sockaddr((const struct sockaddr *) &sockaddr, &want) && !sock_is_icmp(sock) &&
                want.port != 0 && ntohs(want.port) < sysctl_unprivileged_port_start(NULL) &&
                !current_capable(CAP_NET_BIND_SERVICE_))
            return _EACCES;
    }
    // Whose socket this is, for the SO_REUSEPORT same-uid rule: the user
    // that created it (Linux's sock_i_uid, the filesystem uid at socket()),
    // not the one calling bind(). A socket made under one id and bound under
    // another joined the binder's group, so a server that made its socket
    // as root and bound it after dropping privilege shared its port with
    // every process of the user it dropped to. Measured on Linux 6.14 as
    // root (tests/manual/reuseport_socket_owner.c).
    if (sock->socket.net_ns == NULL && (sock->socket.type == SOCK_STREAM_ || sock_is_udp(sock)) &&
            (((struct sockaddr *) &sockaddr)->sa_family == AF_INET || ((struct sockaddr *) &sockaddr)->sa_family == AF_INET6))
        net_stack_publish_yield(sock->socket.type == SOCK_STREAM_, net_main_port(&sockaddr), 0);
    sock->socket.bind_euid = sock->open_creds.known ? sock->open_creds.fsuid : current->euid;

    // A ping socket's port is its id, which is no business of the host's.
    if (sock_is_host_ping(sock)) {
        if (sock->socket.ping_id != 0)
            return _EINVAL;
        in_port_t *port = &((struct sockaddr_in *) &sockaddr)->sin_port;
        const uint16_t id = *port;
        *port = 0;
        err = net_main_bind(sock, &sockaddr);
        if (err < 0)
            return err;
        if (err == 1 && bind(sock->real_fd, (void *) &sockaddr, sockaddr_len) < 0)
            return errno_map();
        sock->socket.inet_bound = true;
        return sock_ping_named(sock, id);
    }

#if defined(__APPLE__)
    if ((sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
            (sock->socket.type == SOCK_STREAM_ || sock->socket.type == SOCK_DGRAM_)) {
        struct inet_bind_info candidate = {};
        if (inet_bind_info_from_sockaddr((const struct sockaddr *) &sockaddr, &candidate)) {
            candidate.v6only = sock_host_v6only(sock);
            if (sock_bound_inet_conflicts(sock, &candidate))
                return _EADDRINUSE;
        }
    }
#endif

    sock_udp_reuseaddr_share(sock);

    // The address of a tun, which the host knows nothing of.
    if (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) {
        err = net_main_bind(sock, &sockaddr);
        if (err < 0)
            return err;
        if (err == 0) {
            if (sock_is_udp(sock))
                net_main_open(sock);
            sockrestart_note_bound(sock);
            return 0;
        }
    }

    if (sock_bind_should_defer(sock, &sockaddr) &&
            sock_bind_probe_ok(sock, &sockaddr, sockaddr_len)) {
        memcpy(sock->socket.deferred_addr, &sockaddr,
               sockaddr_len < sizeof(sock->socket.deferred_addr)
                   ? sockaddr_len : sizeof(sock->socket.deferred_addr));
        sock->socket.deferred_addr_len = sockaddr_len;
        sock->socket.bind_deferred = true;
        return 0;
    }

    err = udp_host_bind(sock, &sockaddr, sockaddr_len);
    if (err < 0) {
        int mapped_err = errno_map();
        if (sock->socket.domain == AF_INET_ &&
                (errno == EADDRNOTAVAIL || errno == EACCES || errno == EPERM)) {
            // Loopback endpoints the host can't provide (a 127.x alias,
            // or a privileged port -- iSH never runs as root) get NAT'd
            // to 127.0.0.1:<ephemeral>; see inet_nat_bind_fallback.
            int nat_err = inet_nat_bind_fallback(sock,
                    (struct sockaddr_in *) &sockaddr, mapped_err);
            if (nat_err == 0) {
                if (sock_is_udp(sock))
                    net_main_open(sock);
                sockrestart_note_bound(sock);
                return 0;
            }
            mapped_err = nat_err;
        }
        unix_bind_failed(sock);
        return mapped_err;
    }
    if (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) {
        uint8_t at[16];
        static const uint8_t any[16];
        const bool v6 = net_emul_addr_bytes(&sockaddr, at);
        sock->socket.inet_bound = true;
        sock->socket.inet_bound_any = memcmp(at, any, v6 ? 16 : 4) == 0;
    }
    if (sock->socket.type == SOCK_DGRAM_)
        unix_listener_register(sock);
    if (sock_is_udp(sock))
        net_main_open(sock);
    sockrestart_note_bound(sock);
    return 0;
}

int_t sys_bind(fd_t sock_fd, addr_t sockaddr_addr, uint_t sockaddr_len) {
    return sys_bind_common(sock_fd, sockaddr_addr, sockaddr_len);
}

int_t sys_bind_guest(fd_t sock_fd, guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    return sys_bind_common(sock_fd, sockaddr_addr, sockaddr_len);
}

static uint32_t ucred_now(void) {
    uint32_t now = (uint32_t) get_uptime().uptime_ticks;
    return now != 0 ? now : 1;
}

struct task *ucred_process(const struct ucred_ *cred) {
    if (cred->pid <= 0)
        return NULL;
    struct task *task = pid_get_task_zombie_global_ref(cred->pid);
    if (task != NULL && cred->seen != 0 && task->start_time_ticks > cred->seen) {
        task_ref_cnt_mod(task, -1);
        task = NULL;
    }
    return task;
}

struct fd *ucred_pidfd(const struct ucred_ *cred) {
    struct task *task = ucred_process(cred);
    if (task == NULL)
        return pidfd_ckpt_new_unbound();
    struct fd *fd = pidfd_create(task);
    task_ref_cnt_mod(task, -1);
    return fd;
}

struct unix_groups *unix_groups_now(void) {
    const unsigned count = current->ngroups;
    struct unix_groups *groups = malloc(sizeof(*groups) + count * sizeof(groups->gid[0]));
    if (groups == NULL)
        return NULL;
    atomic_init(&groups->refs, 1);
    groups->count = count;
    if (count != 0)
        memcpy(groups->gid, current->groups, count * sizeof(groups->gid[0]));
    return groups;
}

struct unix_groups *unix_groups_ref(struct unix_groups *groups) {
    if (groups != NULL)
        atomic_fetch_add(&groups->refs, 1);
    return groups;
}

void unix_groups_put(struct unix_groups *groups) {
    if (groups != NULL && atomic_fetch_sub(&groups->refs, 1) == 1)
        free(groups);
}

void unix_cred_take(struct fd *sock) {
    struct unix_groups *groups = unix_groups_now();
    lock(&peer_lock, 0);
    struct unix_groups *old = sock->socket.unix_groups;
    fill_cred(&sock->socket.unix_cred);
    sock->socket.unix_groups = groups;
    unlock(&peer_lock);
    unix_groups_put(old);
}

void unix_peer_cred_set_locked(struct fd *sock, const struct ucred_ *cred, struct unix_groups *groups) {
    struct unix_groups *old = sock->socket.unix_peer_groups;
    sock->socket.unix_peer_cred = *cred;
    sock->socket.unix_peer_cred_valid = true;
    sock->socket.unix_peer_groups = unix_groups_ref(groups);
    unix_groups_put(old);
}

void fill_cred(struct ucred_ *cred) {
    // The process id, as Linux reports it, not the id of whichever thread is
    // sending or connecting.
    cred->pid = current->tgid;
    cred->uid = current->euid;
    cred->gid = current->egid;
    cred->seen = ucred_now();
}

// The credentials that go with a MESSAGE whose sender named none: its real
// ids, where a connection's (fill_cred, SO_PEERCRED) are its effective ones.
// Linux's scm_send takes current_uid() and current_gid(). A set-id program
// was heard as the user it ran as, not the one who ran it. Measured on Linux
// 6.14 as root (tests/manual/scm_creds_real_ids.c).
static void fill_msg_cred(struct ucred_ *cred) {
    cred->pid = current->tgid;
    cred->uid = current->uid;
    cred->gid = current->gid;
    cred->seen = ucred_now();
}

// AF_UNIX stream/seqpacket listeners by host address, with the credentials of
// the process that called listen(). On Linux a connecting client's
// SO_PEERCRED is the LISTENER's credentials, recorded at listen() and
// available the moment connect() returns. AOK only filled the client's peer
// credentials when the server accept()ed and the cookie handshake linked the
// two (unix_socket_finish_peer), so a client that asked straight after
// connect() got pid 0, uid/gid -1. sd-bus asks exactly then and treats an
// invalid pid as ENODATA: on an Arch guest `systemctl` failed with "Failed to
// connect to system scope bus via local transport: No data available", and
// journald could not identify its stdout clients.
struct unix_listener_cred {
    struct list link;
    uint32_t id;        // never 0
    struct fd *sock;
    char path[sizeof(((struct sockaddr_un *) 0)->sun_path)];
    struct ucred_ cred;
    struct unix_groups *groups;
    // The guest's name for it, for getpeername. (Bound datagram sockets are
    // here for that alone.)
    uint8_t name_len;
    char name[UNIX_NAME_MAX_];
};
static lock_t unix_listener_lock = LOCK_INITIALIZER;
static struct list unix_listeners = LIST_INITIALIZER(unix_listeners);

// A datagram socket that is connected takes what its peer sends and no one else's
// (unix_may_send). How many of those have a name others could send to: each send asks
// who its receiver is only when there is one. (Or one that no longer reads, below.)
static _Atomic int unix_dgrams_choosy;

static void unix_dgram_choose_locked(struct fd *sock, bool choosy) {
    if (sock->socket.dgram_choosy != choosy)
        atomic_fetch_add(&unix_dgrams_choosy, choosy ? 1 : -1);
    sock->socket.dgram_choosy = choosy;
}

static struct unix_listener_cred *unix_listener_of_locked(const struct fd *sock) {
    struct unix_listener_cred *entry;
    list_for_each_entry(&unix_listeners, entry, link)
        if (entry->sock == sock)
            return entry;
    return NULL;
}

void unix_listener_unregister(struct fd *sock) {
    lock(&unix_listener_lock, 0);
    unix_dgram_choose_locked(sock, false);
    struct unix_listener_cred *entry, *tmp;
    list_for_each_entry_safe(&unix_listeners, entry, tmp, link) {
        if (entry->sock == sock) {
            list_remove(&entry->link);
            unix_groups_put(entry->groups);
            free(entry);
        }
    }
    unlock(&unix_listener_lock);
}

// Takes the reference to `groups`.
static void unix_listener_register_as(struct fd *sock, const struct ucred_ *cred, struct unix_groups *groups) {
    struct sockaddr_un addr = {};
    socklen_t len = sizeof(addr);
    struct unix_listener_cred *entry = NULL;
    if (sock->socket.domain == AF_LOCAL_ && getsockname(sock->real_fd, (struct sockaddr *) &addr, &len) == 0 &&
            addr.sun_family == AF_UNIX && addr.sun_path[0] != '\0') {
        unix_listener_unregister(sock); // a second listen() re-records the caller
        entry = calloc(1, sizeof(*entry));
    }
    if (entry == NULL) {
        unix_groups_put(groups);
        return;
    }
    entry->sock = sock;
    entry->groups = groups;
    memcpy(entry->path, addr.sun_path, sizeof(entry->path) - 1);
    entry->cred = *cred;
    entry->name_len = sock->socket.unix_name_len;
    memcpy(entry->name, sock->socket.unix_name, entry->name_len);
    lock(&unix_listener_lock, 0);
    static uint32_t last_id;
    entry->id = ++last_id != 0 ? last_id : ++last_id;
    list_add(&unix_listeners, &entry->link);
    unix_dgram_choose_locked(sock, sock->socket.dgram_peer_set);
    unlock(&unix_listener_lock);
}

static void unix_listener_register(struct fd *sock) {
    struct ucred_ cred;
    fill_cred(&cred);
    unix_listener_register_as(sock, &cred, unix_groups_now());
}

bool unix_listener_ckpt(const struct fd *sock, uint32_t *id, struct ucred_ *cred) {
    lock(&unix_listener_lock, 0);
    const struct unix_listener_cred *entry = unix_listener_of_locked(sock);
    if (entry != NULL) {
        *id = entry->id;
        *cred = entry->cred;
    }
    unlock(&unix_listener_lock);
    return entry != NULL;
}

uint32_t unix_dgram_ckpt_peer(const struct fd *sock) {
    uint32_t id = 0;
    lock(&unix_listener_lock, 0);
    struct unix_listener_cred *entry;
    list_for_each_entry(&unix_listeners, entry, link)
        if (entry->id == sock->socket.dgram_peer_id)
            id = entry->id;
    unlock(&unix_listener_lock);
    return id;
}

void unix_listener_restore(struct fd *sock, const struct ucred_ *cred) {
    unix_listener_register_as(sock, cred, NULL);
}

// How many local datagram sockets no longer read. Each send looks for its receiver
// only when there is one.
static _Atomic int unix_dgrams_deaf;

void unix_dgram_shut(struct fd *sock, uint8_t bits) {
    const uint8_t was = atomic_fetch_or(&sock->socket.shut, bits);
    if (bits & ~was & 1)
        atomic_fetch_add(&unix_dgrams_deaf, 1);
}

void unix_dgram_shut_over(struct fd *sock) {
    if (atomic_load(&sock->socket.shut) & 1)
        atomic_fetch_sub(&unix_dgrams_deaf, 1);
}

// Whether `to`, bound, would take what `sock` sends.
static bool unix_dgram_takes_locked(struct fd *to, const struct fd *sock) {
    if (!to->socket.dgram_choosy)
        return true;
    lock(&peer_lock, 0);
    const bool pair = to->socket.unix_peer == sock;
    unlock(&peer_lock);
    const struct unix_listener_cred *own = pair || to->socket.dgram_peer_id == 0 ? NULL : unix_listener_of_locked(sock);
    return pair || (own != NULL && own->id == to->socket.dgram_peer_id);
}

// Before a connect to the host path `path`.
static bool unix_dgram_may_connect(struct fd *sock, const char *path) {
    if (atomic_load(&unix_dgrams_choosy) == 0)
        return true;
    bool may = true;
    lock(&unix_listener_lock, 0);
    struct unix_listener_cred *entry;
    list_for_each_entry(&unix_listeners, entry, link) {
        if (strcmp(entry->path, path) == 0) {
            may = !sock_is_unix_dgram(entry->sock) || unix_dgram_takes_locked(entry->sock, sock);
            break;
        }
    }
    unlock(&unix_listener_lock);
    return may;
}

// It is connected to nobody now, or to what is bound at the host path `path`. With
// something of its old peer's still to read, that is thrown away, and a peer that was
// connected to it is told (unix_dgram_disconnected). Its old peer over again is no change.
void unix_dgram_repoint(struct fd *sock, const char *path) {
    struct unix_listener_cred *entry, *to = NULL, *from = NULL, *own = NULL;
    lock(&unix_listener_lock, 0);
    list_for_each_entry(&unix_listeners, entry, link) {
        if (path != NULL && strcmp(entry->path, path) == 0 && sock_is_unix_dgram(entry->sock))
            to = entry;
        if (sock->socket.dgram_peer_id != 0 && entry->id == sock->socket.dgram_peer_id)
            from = entry;
        if (entry->sock == sock)
            own = entry;
    }
    const uint32_t id = to != NULL ? to->id : 0;
    const bool had = sock->socket.dgram_peer_set;
    const bool same = had && path != NULL && id != 0 && id == sock->socket.dgram_peer_id;
    sock->socket.dgram_peer_set = path != NULL;
    sock->socket.dgram_peer_id = id;
    unix_dgram_choose_locked(sock, own != NULL && path != NULL);
    int unread = 0;
    if (had && !same && ioctl(sock->real_fd, FIONREAD, &unread) == 0 && unread > 0) {
        lock(&peer_lock, 0);
        struct fd *peer = sock->socket.unix_peer;
        if (peer == NULL && from != NULL && own != NULL && from->sock->socket.dgram_peer_id == own->id)
            peer = from->sock;
        if (peer != NULL && peer != sock) {
            peer->socket.host_connect_error = ECONNRESET;
            socket_wait_wake(peer);
            poll_wakeup_for_host(peer, POLL_ERR);
        }
        unlock(&peer_lock);
    }
    unlock(&unix_listener_lock);
    // (Outside the locks: a descriptor in there may be a socket of this kind, closed.)
    if (unread > 0)
        unix_dgram_discard_queue(sock);
}

// EPIPE when who would get this no longer reads, EPERM when it listens to another, or 0.
static int unix_dgram_receiver_refuses(struct fd *sock, const struct msghdr *msg) {
    struct sockaddr_un at = {};
    if (msg->msg_name == NULL) {
        lock(&peer_lock, 0);
        struct fd *peer = sock->socket.unix_peer;
        const bool deaf = peer != NULL && (atomic_load(&peer->socket.shut) & 1);
        unlock(&peer_lock);
        socklen_t len = sizeof(at);
        if (peer != NULL || getpeername(sock->real_fd, (struct sockaddr *) &at, &len) < 0)
            return deaf ? EPIPE : 0;
    } else {
        memcpy(&at, msg->msg_name, msg->msg_namelen < sizeof(at) ? msg->msg_namelen : sizeof(at));
    }
    if (at.sun_path[0] == '\0')
        return 0;
    int refused = 0;
    lock(&unix_listener_lock, 0);
    struct unix_listener_cred *entry;
    list_for_each_entry(&unix_listeners, entry, link) {
        if (strncmp(entry->path, at.sun_path, sizeof(at.sun_path) - 1) == 0) {
            if (sock_is_unix_dgram(entry->sock))
                refused = !unix_dgram_takes_locked(entry->sock, sock) ? EPERM :
                    atomic_load(&entry->sock->socket.shut) & 1 ? EPIPE : 0;
            break;
        }
    }
    unlock(&unix_listener_lock);
    return refused;
}

// One of these at a time, in all of AOK. Two at once can hang the whole Mac or
// iPad until it is restarted, and no kill ends them.
//
// A datagram sent to a name is a connect, a send and a disconnect to Darwin,
// and its disconnect (XNU's unp_disconnect) holds `disconnect_in_progress`, one
// flag for every AF_UNIX socket of the system. Should the receiver be sending
// at that moment, the disconnect waits for it with the flag held, having let go
// of the receiver's lock just before: when the receiver is done in between, the
// wake-up is lost, and the flag is never given back. From then on any program's
// disconnect or close of such a socket waits for ever, launchd's and sshd's
// clients among them. MEASURED on macOS 26.7.3, 2027-01-01: Darling's server
// answers a few dozen clients on the socket they all send to, and within two
// seconds ssh to that Mac was gone; the shutdown's own report has one thread in
// that wait and everything else behind it.
//
// A socket in a private network namespace is one of these on the host as well.
#if defined(__APPLE__)
static lock_t host_unix_dgrams = LOCK_INITIALIZER;
#endif

void host_unix_dgram_lock(void) {
#if defined(__APPLE__)
    lock(&host_unix_dgrams, 0);
#endif
}

void host_unix_dgram_unlock(void) {
#if defined(__APPLE__)
    const int err = errno;
    unlock(&host_unix_dgrams);
    errno = err;
#endif
}

bool sock_host_is_unix_dgram(const struct fd *sock) {
    return sock->real_fd >= 0 && (sock->socket.domain == AF_LOCAL_ ?
            sock->socket.type == SOCK_DGRAM_ : sock->socket.net_emul && sock->socket.type != SOCK_STREAM_);
}

// (Never a wait for room with the lock held: EAGAIN, as the callers expect of a
// socket they made nonblocking.)
ssize_t host_unix_dgram_sendmsg(int fd, const struct msghdr *msg, int flags) {
    host_unix_dgram_lock();
#if defined(__APPLE__)
    flags |= MSG_DONTWAIT;
#endif
    const ssize_t sent = sendmsg(fd, msg, flags);
    host_unix_dgram_unlock();
    return sent;
}

ssize_t unix_dgram_host_sendmsg(struct fd *sock, const struct msghdr *msg, int real_flags) {
    // (Its old peer let go of it, with something unread: said once.)
    int refused = atomic_load(&sock->socket.shut) & 2 ? EPIPE : sock->socket.host_connect_error;
    if (refused == 0 && (atomic_load(&unix_dgrams_deaf) != 0 || atomic_load(&unix_dgrams_choosy) != 0))
        refused = unix_dgram_receiver_refuses(sock, msg);
    else if (refused != EPIPE)
        sock->socket.host_connect_error = 0;
    if (refused != 0) {
        errno = refused;
        return -1;
    }
    int from = sock->real_fd;
#if defined(__APPLE__)
    // Darwin lets one that is connected send to nobody else (EISCONN). Who it is from
    // is in the datagram, so any socket will do.
    if (msg->msg_name != NULL && sock->socket.dgram_peer_set) {
        from = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (from < 0)
            return -1;
        int size = 0;
        socklen_t len = sizeof(size);
        if (getsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &size, &len) == 0)
            (void) setsockopt(from, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
        real_flags |= MSG_DONTWAIT;
    }
#endif
    ssize_t sent = host_unix_dgram_sendmsg(from, msg, real_flags);
    // (The host's own, of a peer that closed: sock_host_error_is_peer_gone.)
    if (sent < 0 && errno == ECONNRESET)
        sent = host_unix_dgram_sendmsg(from, msg, real_flags);
    if (from != sock->real_fd) {
        const int err = errno;
        close(from);
        errno = err;
    }
    return sent;
}

bool unix_dgram_read_over(struct fd *sock, int real_flags) {
    return (errno == EAGAIN || errno == EWOULDBLOCK) && (atomic_load(&sock->socket.shut) & 1) &&
        sock_is_unix_dgram(sock) && socket_call_is_blocking(sock, real_flags);
}

// The listener's credentials for a client, `sock`, that just connected to host
// path `path`, if a guest listener is registered there; and its name, kept.
static bool unix_listener_cred_for(struct fd *sock, const char *path, struct ucred_ *cred, struct unix_groups **groups) {
    bool found = false;
    char name[UNIX_NAME_MAX_];
    uint8_t name_len = 0;
    lock(&unix_listener_lock, 0);
    struct unix_listener_cred *entry;
    list_for_each_entry(&unix_listeners, entry, link) {
        if (strcmp(entry->path, path) == 0) {
            *cred = entry->cred;
            *groups = unix_groups_ref(entry->groups);
            name_len = entry->name_len;
            memcpy(name, entry->name, name_len);
            found = true;
            break;
        }
    }
    unlock(&unix_listener_lock);
    if (found) {
        lock(&peer_lock, 0);
        sock->socket.unix_peer_known = true;
        sock->socket.unix_peer_name_len = name_len;
        memcpy(sock->socket.unix_peer_name, name, name_len);
        unlock(&peer_lock);
    }
    return found;
}

// Whether the caller may send `cred` as SCM_CREDENTIALS: Linux's
// scm_check_creds. The pid has to be the sender's process id, which any of its
// threads may send, and the uid and gid its real, effective or saved ones.
// CAP_SYS_ADMIN lifts the pid rule, CAP_SETUID and CAP_SETGID the others. An
// id of -1 names nobody. GLib's D-Bus client sends getpid() from its worker
// thread; comparing with that thread's own id refused every such connection
// ("Error sending credentials" from waybar).
//
// What passes is what the reader is told (`sent`, in the machine's numbers,
// as fill_cred's are): a pid other than the sender's own is how
// `systemd-notify --pid=` speaks for another process. It was checked and
// then dropped, and the reader got the sender's own. The capability that
// lifts the pid rule is over the sender's pid namespace, and the pid must
// name a process (ESRCH, after the checks, as scm_send's find_get_pid).
int scm_check_creds(const struct ucred_ *cred, struct ucred_ *sent) {
    // The ids are the sender's user namespace's (kernel/user_ns.h): one it
    // does not map is no id at all.
    uid_t_ uid = current_make_kuid(cred->uid), gid = current_make_kgid(cred->gid);
    if (uid == USER_NS_INVALID_ID || gid == USER_NS_INVALID_ID)
        return _EINVAL;
    pid_t_ pid = current_pid_global(cred->pid);
    if (pid != current->tgid) {
        struct pid_namespace *pid_ns = current_pid_ns();
        if (!ns_capable(pid_ns != NULL ? pid_ns->user_ns : NULL, CAP_SYS_ADMIN_))
            return _EPERM;
    }
    if (uid != current->uid && uid != current->euid && uid != current->suid &&
            !ns_capable(current_user_ns(), CAP_SETUID_))
        return _EPERM;
    if (gid != current->gid && gid != current->egid && gid != current->sgid &&
            !ns_capable(current_user_ns(), CAP_SETGID_))
        return _EPERM;
    if (pid != current->tgid) {
        complex_lockt(&pids_lock, 0);
        bool exists = pid > 0 && pid != PID_NS_NO_PID && pid_get_task_zombie_global(pid) != NULL;
        unlock(&pids_lock);
        if (!exists)
            return _ESRCH;
    }
    sent->pid = pid;
    sent->uid = uid;
    sent->gid = gid;
    sent->seen = ucred_now();
    return 0;
}

bool sock_is_unix_dgram(struct fd *sock) {
    return sock->socket.domain == AF_LOCAL_ && sock->socket.type == SOCK_DGRAM_ &&
        sock->real_fd >= 0;
}

void unix_dgram_cred_hdr_fill(struct fd *sock, struct unix_dgram_cred_hdr *hdr) {
    hdr->magic = UNIX_DGRAM_CRED_MAGIC;
    fill_msg_cred(&hdr->cred);
    hdr->scm_cookie = 0;
    // (The length is set once the name is there, by a bind in another thread.)
    hdr->name_len = __atomic_load_n(&sock->socket.unix_name_len, __ATOMIC_ACQUIRE);
    memset(hdr->name, 0, sizeof(hdr->name));
    memcpy(hdr->name, sock->socket.unix_name, hdr->name_len);
}

// Who a message on an AF_LOCAL socket is from, for recvfrom and recvmsg: the
// name in a datagram's header, or the other end of a connection. A sender with
// no name, and the end of a stream, have an address 0 long, as on Linux.
int unix_sender_write(struct fd *sock, const struct unix_dgram_cred_hdr *hdr, bool got_message,
        guest_addr_t addr, uint_t room, uint_t *len) {
    char name[UNIX_NAME_MAX_];
    uint_t name_len = 0;
    if (got_message && hdr != NULL) {
        name_len = hdr->name_len <= sizeof(name) ? hdr->name_len : 0;
        memcpy(name, hdr->name, name_len);
    } else if (got_message) {
        unix_socket_finish_peer(sock);
        lock(&peer_lock, 0);
        struct fd *peer = sock->socket.unix_peer;
        name_len = peer != NULL ? peer->socket.unix_name_len :
            sock->socket.unix_peer_known ? sock->socket.unix_peer_name_len : 0;
        memcpy(name, peer != NULL ? peer->socket.unix_name : sock->socket.unix_peer_name, name_len);
        unlock(&peer_lock);
    }
    *len = 0;
    if (name_len == 0)
        return 0;
    struct {
        uint16_t family;
        char name[UNIX_NAME_MAX_];
    } from = {.family = AF_LOCAL_};
    memcpy(from.name, name, name_len);
    *len = offsetof(struct sockaddr_, data) + name_len;
    return user_write(addr, &from, room < *len ? room : *len) ? _EFAULT : 0;
}

// Linux's net.core.wmem_default and rmem_default: what SO_SNDBUF and
// SO_RCVBUF read on a new socket, and less 32 the largest message a send
// takes (unix_dgram_sendmsg).
#define UNIX_LINUX_BUF 212992
#define UNIX_SEQPACKET_LINUX_BUF UNIX_LINUX_BUF
// Room for what AOK puts before a datagram (struct unix_dgram_cred_hdr).
#define UNIX_DGRAM_EXTRA 512
// The host buffers under a framed socket. A frame goes out whole only while it
// fits the host send buffer (the low-water mark that keeps it whole is clamped
// to that, and a larger frame goes out in pieces -- measured), so they must
// hold the largest frame a guest may send. Darwin's default for a unix stream
// is 8192.
#define UNIX_SEQPACKET_HOST_BUF 262144

bool sock_is_unix_seqpacket(struct fd *sock) {
    return sock->socket.domain == AF_LOCAL_ && sock->socket.seqpacket_framed &&
        sock->real_fd >= 0;
}

void unix_seqpacket_host_buffers(struct fd *sock, int size) {
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    int got = 0;
    socklen_t len = sizeof(got);
    if (getsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &got, &len) == 0)
        sock->socket.seqpacket_host_buf = got;
}

// Every guest SEQPACKET socket whose host socket turned out to be a stream:
// socket(), socketpair(), accept() and a checkpoint's rebuild all come
// through sock_fd_adopt. A host that has SEQPACKET of its own keeps it.
void unix_seqpacket_host_init(struct fd *sock) {
    if (sock->socket.domain != AF_LOCAL_ || sock->socket.type != SOCK_SEQPACKET_ ||
            sock->real_fd < 0)
        return;
    int host_type = 0;
    socklen_t len = sizeof(host_type);
    if (getsockopt(sock->real_fd, SOL_SOCKET, SO_TYPE, &host_type, &len) < 0 ||
            host_type != SOCK_STREAM)
        return;
    sock->socket.seqpacket_framed = true;
    lock_init(&sock->socket.seqpacket_send_lock, "seqpacket_send\0");
    lock_init(&sock->socket.seqpacket_recv_lock, "seqpacket_recv\0");
    sock->socket.seqpacket_lowat = 0;
    unix_seqpacket_host_buffers(sock, UNIX_SEQPACKET_HOST_BUF);
    // Linux's numbers, not the host's, as a Linux socket reports them.
    sock->socket.so_sndbuf = UNIX_SEQPACKET_LINUX_BUF;
    sock->socket.so_rcvbuf = UNIX_SEQPACKET_LINUX_BUF;
    sock->socket.so_sndbuf_set = true;
    sock->socket.so_rcvbuf_set = true;
}

// The host buffers under any other unix socket. Darwin gives a stream 8 KiB and a
// datagram socket 2, where Linux holds about 200 KiB of either
// (tests/manual/unix_socket_room.c): a program that wrote 9 KiB before anybody
// read stood still, and a 4 KiB datagram, which syslog and journald send, was
// EMSGSIZE. A stream is held back by the sender's buffer. A datagram is limited by
// it, the queue by the receiver's.
void unix_host_buffers_init(struct fd *sock) {
    if (sock->socket.domain != AF_LOCAL_ || sock->real_fd < 0 || sock->socket.seqpacket_framed ||
            (sock->socket.type != SOCK_STREAM_ && sock->socket.type != SOCK_DGRAM_))
        return;
#if defined(__APPLE__)
    unix_host_buffers(sock, UNIX_LINUX_BUF);
#endif
    sock->socket.so_sndbuf = sock->socket.so_rcvbuf = UNIX_LINUX_BUF;
    sock->socket.so_sndbuf_set = sock->socket.so_rcvbuf_set = true;
}

void unix_host_buffers(struct fd *sock, uint32_t sndbuf) {
    bool dgram = sock->socket.type == SOCK_DGRAM_;
    int send = dgram ? (int) sndbuf + UNIX_DGRAM_EXTRA : (int) sndbuf;
    // What is in the queue is the senders' business on Linux, not the receiver's.
    int receive = dgram && send < UNIX_SEQPACKET_HOST_BUF ? UNIX_SEQPACKET_HOST_BUF : send;
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &send, sizeof(send));
    (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_RCVBUF, &receive, sizeof(receive));
}

// Is a datagram of `len` bytes more than Linux would take on this socket?
bool unix_dgram_too_long(struct fd *sock, size_t len) {
    return sock_is_unix_dgram(sock) && sock->socket.so_sndbuf_set && len + 32 > sock->socket.so_sndbuf;
}

// The largest message a send takes whole: Linux's limit, and the host's.
static size_t unix_seqpacket_max_msg(struct fd *sock) {
    size_t linux_max = sock->socket.so_sndbuf > 32 ? sock->socket.so_sndbuf - 32 : 0;
    size_t host_buf = sock->socket.seqpacket_host_buf > 0 ?
        (size_t) sock->socket.seqpacket_host_buf : 0;
    size_t host_max = host_buf > sizeof(struct unix_seqpacket_hdr) ?
        host_buf - sizeof(struct unix_seqpacket_hdr) : 0;
    return linux_max < host_max ? linux_max : host_max;
}

// Send one message as one frame: all of it or nothing, as a host sendmsg on a
// datagram socket would. What keeps the host stream's write whole is
// SO_SNDLOWAT at the frame's size: Darwin's sosend neither writes nor waits
// while the free space is below the low-water mark, so with the mark at the
// frame size nothing goes until all of it fits (measured: never a partial
// write, and a reader never sees part of a frame). The host descriptor is
// nonblocking, so "until it fits" is EAGAIN, which the callers wait out as
// for any other send. `scm_cookie` rides in the header. Returns the payload
// length, or -1 with errno set.
ssize_t unix_seqpacket_sendmsg(struct fd *sock, const struct msghdr *msg, int flags,
                                      uint64_t scm_cookie, const struct ucred_ *sent_cred) {
    size_t len = sock_iov_requested(msg->msg_iov, msg->msg_iovlen);
    // (The other end closed with something unread. A stream's send says EPIPE, and
    // leaves this to be read.)
    if (sock->socket.host_connect_error != 0) {
        errno = sock->socket.host_connect_error;
        sock->socket.host_connect_error = 0;
        return -1;
    }
    if (len > unix_seqpacket_max_msg(sock)) {
        errno = EMSGSIZE;
        return -1;
    }
    struct unix_seqpacket_hdr hdr = {
        .magic = UNIX_SEQPACKET_MAGIC,
        .len = (uint32_t) len,
        .scm_cookie = scm_cookie,
    };
    if (sent_cred != NULL)
        hdr.cred = *sent_cred;
    else
        fill_msg_cred(&hdr.cred);
    struct iovec stack_iov[9];
    struct iovec *iov = stack_iov;
    size_t iovlen = (size_t) msg->msg_iovlen + 1;
    if (iovlen > sizeof(stack_iov) / sizeof(stack_iov[0])) {
        iov = malloc(iovlen * sizeof(*iov));
        if (iov == NULL) {
            errno = ENOMEM;
            return -1;
        }
    }
    iov[0] = (struct iovec) {.iov_base = &hdr, .iov_len = sizeof(hdr)};
    if (msg->msg_iovlen > 0)
        memcpy(&iov[1], msg->msg_iov, (size_t) msg->msg_iovlen * sizeof(*iov));
    struct msghdr host = {.msg_iov = iov, .msg_iovlen = (int) iovlen};
    int frame = (int) (sizeof(hdr) + len);

    // The lock keeps the mark and the write together: another sender's
    // frame size set in between could let this one go out in pieces. It is
    // never held across a wait -- the write below cannot block.
    lock(&sock->socket.seqpacket_send_lock, 0);
    if (sock->socket.seqpacket_lowat != frame &&
            setsockopt(sock->real_fd, SOL_SOCKET, SO_SNDLOWAT, &frame, sizeof(frame)) == 0)
        sock->socket.seqpacket_lowat = frame;
    ssize_t sent = sendmsg(sock->real_fd, &host, flags | MSG_DONTWAIT);
    int saved = errno;
    // Part of a frame would derail every message after it, so it has to be
    // finished, whatever that costs this one caller. The mark makes it
    // unreachable; this is the belt to that brace.
    while (sent > 0 && sent < frame) {
        static _Atomic bool warned;
        if (!atomic_exchange(&warned, true))
            printk("WARNING: a SEQPACKET frame went out in pieces (%zd of %d); finishing it\n",
                   sent, frame);
        size_t done = (size_t) sent;
        struct iovec rest[sizeof(stack_iov) / sizeof(stack_iov[0])];
        struct iovec *rest_iov = iovlen <= sizeof(rest) / sizeof(rest[0]) ? rest :
            malloc(iovlen * sizeof(*rest_iov));
        if (rest_iov == NULL)
            break;
        memcpy(rest_iov, iov, iovlen * sizeof(*rest_iov));
        int rest_len = (int) iovlen;
        socket_iov_advance(rest_iov, &rest_len, done);
        struct msghdr more = {.msg_iov = rest_iov, .msg_iovlen = rest_len};
        struct pollfd out = {.fd = sock->real_fd, .events = POLLOUT};
        poll(&out, 1, 100);
        ssize_t n = sendmsg(sock->real_fd, &more, flags | MSG_DONTWAIT);
        if (rest_iov != rest)
            free(rest_iov);
        if (n < 0 && errno != EAGAIN && errno != EINTR)
            break;
        if (n > 0)
            sent += n;
    }
    unlock(&sock->socket.seqpacket_send_lock);
    if (iov != stack_iov)
        free(iov);
    if (sent < 0) {
        errno = saved;
        return -1;
    }
    return (ssize_t) len;
}

// A whole frame waiting? Frames are written whole, so a header with part of
// its frame behind it is one a checkpoint's requeue is still writing, and the
// rest is a moment away.
static bool unix_seqpacket_frame_ready(struct fd *sock, const struct unix_seqpacket_hdr *hdr) {
    int avail = 0;
    if (ioctl(sock->real_fd, FIONREAD, &avail) < 0)
        return true; // let the read below find out
    return avail >= 0 && (size_t) avail >= sizeof(*hdr) + hdr->len;
}

// Take one message off the host stream, as a host recvmsg takes one datagram:
// the payload lands in msg's iovs, as much as they hold, and the rest of the
// message is discarded with it -- MSG_TRUNC in msg_flags says so -- unless
// the read is a MSG_PEEK, which takes nothing. *hdr gets the frame's header:
// the payload's full length, the sender's credentials and its SCM parcel's
// cookie. Returns the bytes delivered, 0 at end of file, or -1 with errno --
// EAGAIN while no whole message is waiting (the host descriptor is always
// nonblocking; the callers wait for POLLIN).
static ssize_t unix_seqpacket_recvmsg_locked(struct fd *sock, struct msghdr *msg, int flags,
                                             struct unix_seqpacket_hdr *hdr) {
    memset(hdr, 0, sizeof(*hdr));
    msg->msg_flags = 0;
    msg->msg_controllen = 0;
    msg->msg_namelen = 0;
    ssize_t n = recv(sock->real_fd, hdr, sizeof(*hdr), MSG_PEEK | MSG_DONTWAIT);
    if (n <= 0)
        return n;
    if (hdr->magic != UNIX_SEQPACKET_MAGIC) {
        // Bytes that are not a frame. Nothing in the emulator writes those
        // to a framed socket, so this is a bug somewhere -- but a reader
        // wedged behind it for good would be worse than the bytes as they
        // are, which is what it gets.
        static _Atomic bool warned;
        if (!atomic_exchange(&warned, true))
            printk("WARNING: a SEQPACKET socket received bytes that are not a frame "
                   "(first word %#x); delivering them unframed\n", hdr->magic);
        memset(hdr, 0, sizeof(*hdr));
        return recvmsg(sock->real_fd, msg, (flags & MSG_PEEK) | MSG_DONTWAIT);
    }
    if ((size_t) n < sizeof(*hdr) || !unix_seqpacket_frame_ready(sock, hdr)) {
        errno = EINPROGRESS; // unix_seqpacket_recvmsg: not yet, but soon
        return -1;
    }

    size_t cap = sock_iov_requested(msg->msg_iov, msg->msg_iovlen);
    size_t take = hdr->len < cap ? hdr->len : cap;
    // The header into scratch, then the caller's iovs cut down to `take`.
    struct unix_seqpacket_hdr scratch;
    struct iovec stack_iov[9];
    struct iovec *iov = stack_iov;
    size_t iovlen = (size_t) msg->msg_iovlen + 1;
    if (iovlen > sizeof(stack_iov) / sizeof(stack_iov[0])) {
        iov = malloc(iovlen * sizeof(*iov));
        if (iov == NULL) {
            errno = ENOMEM;
            return -1;
        }
    }
    iov[0] = (struct iovec) {.iov_base = &scratch, .iov_len = sizeof(scratch)};
    size_t used = 1, left = take;
    for (size_t i = 0; i < (size_t) msg->msg_iovlen && left > 0; i++) {
        size_t chunk = msg->msg_iov[i].iov_len < left ? msg->msg_iov[i].iov_len : left;
        iov[used++] = (struct iovec) {.iov_base = msg->msg_iov[i].iov_base, .iov_len = chunk};
        left -= chunk;
    }
    struct msghdr host = {.msg_iov = iov, .msg_iovlen = (int) used};
    n = recvmsg(sock->real_fd, &host, (flags & MSG_PEEK) | MSG_DONTWAIT);
    int saved = errno;
    if (iov != stack_iov)
        free(iov);
    if (n < 0) {
        errno = saved;
        return -1;
    }
    size_t got = (size_t) n > sizeof(scratch) ? (size_t) n - sizeof(scratch) : 0;
    if (!(flags & MSG_PEEK)) {
        // What did not fit goes with the message. It is all there already
        // (unix_seqpacket_frame_ready), so this never waits.
        size_t discard = hdr->len - take;
        char sink[4096];
        while (discard > 0) {
            ssize_t d = recv(sock->real_fd, sink, discard < sizeof(sink) ? discard : sizeof(sink),
                             MSG_DONTWAIT);
            if (d < 0 && errno == EINTR)
                continue;
            if (d <= 0)
                break;
            discard -= (size_t) d;
        }
    }
    if (hdr->len > take)
        msg->msg_flags |= MSG_TRUNC;
    return (ssize_t) (got < take ? got : take);
}

// The lock makes the look at the header and the read of its frame one step:
// two readers of one socket otherwise saw the same header, and the second read
// the NEXT frame's bytes by the first one's length, and every message after
// that was garbage. Nothing under it waits; a frame still arriving is waited
// for outside it.
ssize_t unix_seqpacket_recvmsg(struct fd *sock, struct msghdr *msg, int flags,
                                      struct unix_seqpacket_hdr *hdr) {
    lock(&sock->socket.seqpacket_recv_lock, 0);
    ssize_t n = unix_seqpacket_recvmsg_locked(sock, msg, flags, hdr);
    int saved = errno;
    unlock(&sock->socket.seqpacket_recv_lock);
    if (n < 0 && saved == EINPROGRESS) {
        usleep(1000);
        saved = EAGAIN;
    }
    errno = saved;
    return n;
}

// SIOCINQ for SEQPACKET: Linux counts the payload of every queued message
// (unix_inq_len); the host counts frame headers too.
int unix_seqpacket_queued_bytes(struct fd *sock) {
    // Under the receive lock, so the queue starts at a frame, not in the
    // middle of one a reader is taking.
    lock(&sock->socket.seqpacket_recv_lock, 0);
    int avail = 0;
    if (ioctl(sock->real_fd, FIONREAD, &avail) < 0) {
        unlock(&sock->socket.seqpacket_recv_lock);
        return -1;
    }
    if (avail <= 0) {
        unlock(&sock->socket.seqpacket_recv_lock);
        return 0;
    }
    char *buf = malloc((size_t) avail);
    if (buf == NULL) {
        unlock(&sock->socket.seqpacket_recv_lock);
        errno = ENOMEM;
        return -1;
    }
    ssize_t n = recv(sock->real_fd, buf, (size_t) avail, MSG_PEEK | MSG_DONTWAIT);
    unlock(&sock->socket.seqpacket_recv_lock);
    int total = 0;
    size_t off = 0;
    while (n > 0 && off + sizeof(struct unix_seqpacket_hdr) <= (size_t) n) {
        struct unix_seqpacket_hdr hdr;
        memcpy(&hdr, buf + off, sizeof(hdr));
        if (hdr.magic != UNIX_SEQPACKET_MAGIC)
            break;
        total += (int) hdr.len;
        off += sizeof(hdr) + hdr.len;
    }
    free(buf);
    return total;
}

// A socket closing with messages still queued: whatever descriptors rode in
// with them are released, as Linux releases them with the queue. Their
// parcels wait in the registry for the reader, with no expiry (see
// unix_dgram_scm_register), so nothing else would.
void unix_seqpacket_discard_queue(struct fd *sock) {
    // What is queued now, and no more: a peer still sending must not keep
    // the close going.
    int budget = 0;
    if (ioctl(sock->real_fd, FIONREAD, &budget) < 0)
        return;
    while (budget > 0) {
        struct unix_seqpacket_hdr hdr;
        struct msghdr none = {0};
        ssize_t n = unix_seqpacket_recvmsg(sock, &none, 0, &hdr);
        if (n < 0 || hdr.magic != UNIX_SEQPACKET_MAGIC)
            break;
        budget -= (int) (sizeof(hdr) + hdr.len);
        if (hdr.scm_cookie != 0) {
            struct scm *dropped = unix_dgram_scm_take(hdr.scm_cookie);
            if (dropped != NULL)
                scm_free(dropped);
        }
    }
}

// The same for a datagram socket. Its parcels do expire (see
// unix_dgram_scm_register), but a minute is a long time for descriptors
// nobody can receive any more to stay open and stay counted against their
// sender (unix_inflight_charge). Bounded, so a peer still sending cannot keep
// the close going.
void unix_dgram_discard_queue(struct fd *sock) {
    for (int i = 0; i < 4096; i++) {
        struct unix_dgram_cred_hdr hdr;
        ssize_t n = recv(sock->real_fd, &hdr, sizeof(hdr), MSG_DONTWAIT);
        if (n < 0)
            break;
        if (n < (ssize_t) sizeof(hdr) || hdr.magic != UNIX_DGRAM_CRED_MAGIC || hdr.scm_cookie == 0)
            continue;
        struct scm *dropped = unix_dgram_scm_take(hdr.scm_cookie);
        if (dropped != NULL)
            scm_free(dropped);
    }
}

// /dev/log and /run|/dev/initctl have a built-in fallback sink so guests can
// log (or send initctl messages) even when no daemon is running. But if a real
// daemon (e.g. syslog-ng) has bound the socket, we must connect to it for real
// and deliver messages; only fall back to the built-in sink when nothing is
// listening. This marks the socket as a sink; callers use it when the real
// connect/send fails with no listener.
static bool sock_devlog_initctl_fallback(struct fd *sock, bool devlog_target, bool initctl_target) {
    if (devlog_target) {
        sock->socket.unix_devlog_sink = true;
        unix_cred_take(sock);
        sock_debug_event("connect-devlog-fallback", sock, 0, 0);
        return true;
    }
    if (initctl_target) {
        sock->socket.unix_initctl_sink = true;
        unix_cred_take(sock);
        sock_debug_event("connect-initctl-fallback", sock, 0, 0);
        return true;
    }
    return false;
}

// The port a UDP connect() to port 0 is made to on the host (see
// sys_connect_common): discard, so that if anything were ever sent there it
// would be the one port meant to swallow it. Nothing is, by design.
#define SOCK_PORT0_STAND_IN 9

static bool sock_can_disconnect(struct fd *sock) {
    if (sock->socket.domain == AF_LOCAL_)
        return sock->socket.type == SOCK_DGRAM_;
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_)
        return false;
    return true;
}

// Linux resets the connection, or gives up making it, or stops listening, and the
// socket is as good as new: bound where it was told to be, with its options, and with
// ECONNRESET to say once if it was in a connection. To the host that is another socket.
static void sock_tcp_renewed(struct fd *sock, bool reset) {
    sock->socket.conn_dead = false;
    sock->urgent_held = false;
    atomic_store(&sock->socket.host_connecting, false);
    atomic_store(&sock->socket.shut, 0);
    sock->socket.host_connect_error = reset ? ECONNRESET : 0;
    poll_forget_host_events(sock);
    poll_rearm_host_fd(sock);
    poll_wakeup_for_host(sock, POLL_WRITE | POLL_HUP | (reset ? POLL_ERR : 0));
}

static int sock_tcp_disconnect(struct fd *sock) {
    if (sock->socket.net_emul) {
        bool reset = net_stack_let_go(sock);
        if (sock->socket.net_emul_pair != 0) {
            reset = reset || !net_emul_pair_over(sock);
            net_emul_unpaired(sock, true);
        }
        net_emul_unlisten(sock);
        int err = sock_ckpt_renew_tcp(sock);
        sock->socket.listening = false;
        sock->socket.net_emul_peer_set = false;
        atomic_store(&sock->socket.net_emul_reset, false);
        if (err >= 0)
            err = net_emul_renewed(sock);
        sock_tcp_renewed(sock, reset);
        return err;
    }
#if defined(__APPLE__)
    struct tcp_connection_info info;
    socklen_t len = sizeof(info);
    int state = getsockopt(sock->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &len) == 0 ?
        sock_darwin_tcp_state(sock, info.tcpi_state) : 0;
    // netinet/tcp_fsm.h, which iOS does not ship: SYN_SENT to FIN_WAIT_1, and
    // FIN_WAIT_2. After those both ends have finished.
    const bool reset = (state >= 2 && state <= 6) || state == 9 || net_stack_connecting(sock);
    (void) net_stack_let_go(sock);
    struct sockaddr_storage at = {}, link = {};
    len = sizeof(at);
    // (By an address of one of our links, the host's is another.)
    const bool by_link = net_main_bound_addr(sock, &link);
    const bool named = !by_link && sock->socket.deferred_addr_len == 0 &&
        (sock->socket.inet_bound || sock->socket.inet_nat_bound || sock->socket.listening) &&
        getsockname(sock->real_fd, (struct sockaddr *) &at, &len) == 0;
    int err = sock_ckpt_renew_tcp(sock);
    if (err < 0)
        return err;
    if (named) {
        if (sock->socket.inet_bound_any && at.ss_family == AF_INET6)
            memset(&((struct sockaddr_in6 *) &at)->sin6_addr, 0, sizeof(struct in6_addr));
        else if (sock->socket.inet_bound_any)
            ((struct sockaddr_in *) &at)->sin_addr.s_addr = htonl(INADDR_ANY);
        memcpy(sock->socket.deferred_addr, &at, len);
        sock->socket.deferred_addr_len = len;
    }
    sock->socket.bind_deferred = sock->socket.deferred_addr_len != 0;
    if (sock->socket.listening) {
        sockrestart_end_listen(sock);
        sock->socket.listening = false;
        net_main_close(sock);
    }
    net_main_disconnected(sock);
    if (by_link) {
        net_main_close(sock);
        (void) net_main_bind(sock, &link);
    }
    sock->socket.inet_nat_peer = false;
    sock_tcp_renewed(sock, reset);
    return 0;
#else
    struct sockaddr to = {.sa_family = AF_UNSPEC};
    if (connect(sock->real_fd, &to, sizeof(to)) < 0)
        return errno_map();
    sock->socket.listening = false;
    return 0;
#endif
}

static int sock_disconnect(struct fd *sock) {
    if (sock->socket.type == SOCK_STREAM_)
        return sock_tcp_disconnect(sock);
    if (sock->socket.net_emul) {
        net_emul_disconnected(sock);
        return 0;
    }
    // Darwin breaks the association first and then refuses the address, so what
    // it answers says nothing.
    struct sockaddr to = {.sa_family = AF_UNSPEC};
    const bool unix_dgram = sock_host_is_unix_dgram(sock);
    if (unix_dgram)
        host_unix_dgram_lock();
    connect(sock->real_fd, &to, sizeof(to));
    if (unix_dgram)
        host_unix_dgram_unlock();
    net_main_disconnected(sock);
    sock->socket.inet_port0_peer = false;
    if (sock_is_unix_dgram(sock))
        unix_dgram_repoint(sock, NULL);
    if (sock->socket.unix_peer != NULL) {
        lock(&peer_lock, 0);
        struct fd *peer = sock->socket.unix_peer;
        if (peer != NULL)
            peer->socket.unix_peer = NULL;
        sock->socket.unix_peer = NULL;
        unlock(&peer_lock);
    }
    sock->socket.unix_peer_known = false;
    return 0;
}

static int_t sys_connect_common(fd_t sock_fd, guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    STRACE("connect(%d, 0x%llx, %d)", sock_fd, (unsigned long long) sockaddr_addr, sockaddr_len);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == PF_PACKET_)
        return _EOPNOTSUPP;
    sock_debug_guest_sockaddr("connect", sock, sockaddr_addr, sockaddr_len);
    // Remember whether this is a /dev/log or initctl target; try a real connect
    // first and fall back to the built-in sink only if nothing is bound there.
    bool connect_devlog_target = false;
    bool connect_initctl_target = false;
    if (sock->socket.domain == AF_LOCAL_) {
        sock->socket.unix_devlog_sink = false;
        sock->socket.unix_initctl_sink = false;
        connect_devlog_target = guest_sockaddr_is_devlog(sockaddr_addr, sockaddr_len);
        connect_initctl_target = !connect_devlog_target &&
            guest_sockaddr_is_initctl(sockaddr_addr, sockaddr_len);
    }
    int denied = sock_landlock_tcp(sock, false, sockaddr_addr, sockaddr_len);
    if (denied < 0)
        return denied;
    // AF_UNSPEC lets go of the peer instead.
    uint16_t family;
    if (sockaddr_len >= sizeof(family)) {
        if (user_get(sockaddr_addr, family))
            return _EFAULT;
        if (family == AF_UNSPEC && sock_can_disconnect(sock))
            return sock_disconnect(sock);
    }
    denied = sock_addr_refused(sock, sockaddr_addr, sockaddr_len, false);
    if (denied < 0)
        return denied;
    // A deferred bind is this connection's source address, so it has to be
    // real before we connect.
    int deferred_err = sock_bind_materialize(sock);
    if (deferred_err < 0)
        return deferred_err;
    if (sock->socket.type == SOCK_STREAM_ && sock->socket.domain != AF_LOCAL_ && sock_tcp_unconnected(sock))
        poll_forget_host_events(sock);

    struct sockaddr_max_ sockaddr;
    int peer_type = 0;
    int err = sockaddr_read_type(sockaddr_addr, &sockaddr, &sockaddr_len, &peer_type);
    if (err < 0) {
        // No real socket is bound at /dev/log or initctl: fall back to the
        // built-in sink so logging/initctl still succeed without a daemon.
        if (sock_devlog_initctl_fallback(sock, connect_devlog_target, connect_initctl_target))
            return 0;
        // Linux reports connect() to a missing abstract UNIX socket as
        // ECONNREFUSED, which util-linux agetty expects for its Plymouth probe.
        if (err == _ENOENT && sock->socket.domain == AF_LOCAL_ &&
                guest_sockaddr_is_abstract_local(sockaddr_addr, sockaddr_len))
            return _ECONNREFUSED;
        sock_debug_event("connect-parse-fail", sock, -1, err);
        return err;
    }

    if (sock->socket.domain == AF_NETLINK_) {
        struct sockaddr_nl_ *addr = (struct sockaddr_nl_ *) &sockaddr;
        if (addr->nl_family != AF_NETLINK_)
            return _EINVAL;
        if (addr->nl_pid != 0)
            return _ECONNREFUSED;
        sock->socket.netlink_groups = addr->nl_groups;
        sock_debug_event("connect-netlink", sock, 0, 0);
        return 0;
    }

    // A unix connection joins two sockets of one type; anything else is
    // EPROTOTYPE (Linux's unix_find_other). The host told stream from datagram
    // itself, but a SEQPACKET socket here IS a host stream (see
    // unix_seqpacket_hdr), so a SEQPACKET client reached a STREAM listener,
    // and the other way round, and each side then misread the other's bytes.
    if (sock->socket.domain == AF_LOCAL_ && peer_type != 0 && peer_type != sock->socket.type)
        return _EPROTOTYPE;

    // A private network namespace: before anything can turn the address into
    // one on the host (the loopback NAT below would).
    int net_gate = sock_net_dest_gate(sock, &sockaddr);
    if (net_gate < 0)
        return net_gate;
    uint16_t net_emul_stream_port = 0;
    if (sock->socket.net_emul) {
        const struct sockaddr *dest = (const struct sockaddr *) &sockaddr;
        if (sock_net_emul_dgram(sock)) {
            // A datagram socket's connect is a note of where to send: no
            // receiver need exist yet, so there is nothing to ask the host.
            if (dest->sa_family == AF_UNSPEC) {
                net_emul_disconnected(sock);
                if (sock->socket.net_emul_icmp)
                    net_emul_icmp_named(sock, 0);
                return 0;
            }
            const int scope_err = sock_link_scope(sock, dest, true);
            if (scope_err < 0)
                return scope_err;
            // Somewhere it can go: its loopback, or across a veth.
            bool dest_v6;
            uint8_t src[16], dst[16];
            int route_err = net_emul_route(sock, dest, 0, &dest_v6, src, dst);
            if (route_err == _ENETUNREACH)
                return route_err;
            if (!dest_v6 && !sock->socket.net_emul_icmp && net_emul_for_many(sock->socket.net_ns, false, dst) && !sock_may_broadcast(sock, dst))
                return _EACCES;
            if (sock->socket.net_emul_icmp) {
                // (No port to remember: only that there is a destination.)
                sock->socket.net_emul_dest_port = 1;
                net_emul_connected(sock, dest_v6, src, dst);
                sock->socket.icmp_peer_port = ((const struct sockaddr_in *) dest)->sin_port;
                net_emul_icmp_named(sock, 0);
                return 0;
            }
            if (!sock->socket.net_emul_bound) {
                int bind_err = net_emul_bind_port(sock, 0, true);
                if (bind_err < 0)
                    return bind_err;
            }
            sock->socket.net_emul_dest_port = ((const struct sockaddr_in *) dest)->sin_port;
            // (On a link, to an address nobody there has, too: a destination
            // all the same, as Linux's UDP connect leaves it.)
            net_emul_connected(sock, dest_v6, src, dst);
            return 0;
        }
        // (A connection with a group there is no way to, whatever link was said.)
        const int scope_err = dest->sa_family == AF_INET6 && ((const struct sockaddr_in6 *) &sockaddr)->sin6_addr.s6_addr[0] == 0xff ?
            _ENETUNREACH : sock_link_scope(sock, dest, true);
        if (scope_err < 0)
            return scope_err;
        // A stream: to the listener's binding, from a port of its own.
        bool nonblock = (fd_getflags(sock) & O_NONBLOCK_) != 0;
        int again = net_stack_connect_again(sock, nonblock);
        if (again <= 0)
            return again;
        net_emul_stream_port = ((const struct sockaddr_in *) dest)->sin_port;
        struct net_fwd_path path;
        int emul_err = net_emul_dest(sock, &sockaddr, &sockaddr_len, true, 0, &path);
        if (emul_err < 0)
            return emul_err;
        if (emul_err == 1) {
            // Beyond the private namespaces, where it takes as long as the far end does.
            sock->socket.net_emul_dest_port = net_emul_stream_port;
            return net_stack_connect_path(sock, &path, nonblock);
        }
    }

    // By a tun beside the machine's own interfaces?
    int through_tun = net_main_connect(sock, &sockaddr, &sockaddr_len, (fd_getflags(sock) & O_NONBLOCK_) != 0, &err);
    if (through_tun == 1)
        return err;
    if (through_tun == 2)
        sock->socket.inet_nat_peer = false;

    if (sock->socket.domain == AF_INET_ && !sock->socket.net_emul && !through_tun) {
        struct sockaddr_in guest_dest = *(struct sockaddr_in *) &sockaddr;
        if (inet_nat_rewrite_dest(sock, &sockaddr)) {
            // Remember the endpoint the guest THINKS it connected to, so
            // getpeername reports it instead of the NAT'd host one.
            sock->socket.inet_nat_peer = true;
            sock->socket.inet_nat_peer_addr = guest_dest.sin_addr.s_addr;
            sock->socket.inet_nat_peer_port = guest_dest.sin_port;
        }
    }

    // Linux lets a UDP socket connect to port 0: it looks the route up, picks
    // the source address, and is connected. Darwin refuses the port with
    // EADDRNOTAVAIL. glibc's getaddrinfo sorts its answers by connecting a
    // UDP socket to each, port 0 when no service was asked for (RFC 6724
    // rule 1, "avoid unusable destinations"), so with every probe refused it
    // ranked an IPv6 address first on a network with no IPv6 route at all,
    // and `ping google.com` went nowhere while `ping 8.8.8.8` worked. The
    // host connects to a stand-in port instead, which asks the host the same
    // route question. As on Linux, getpeername then says ENOTCONN (there is
    // no peer port), and a send without an address goes nowhere: Linux's goes
    // to port 0, where nothing listens.
    //
    // UDP only. A ping socket (SOCK_DGRAM with IPPROTO_ICMP or ICMPV6) is a
    // datagram socket too, and its address has port 0 because ICMP has no
    // ports: connected, it is connected to the host, and its sends must go.
    // Taken for UDP it was, and every echo request a connected ping socket
    // sent was dropped as sent -- SmallCLUE's ping connects, so it lost every
    // reply, to 127.0.0.1 too (native_net_options skipped as "ping cannot
    // reach 127.0.0.1" on every root from then on).
    bool port0_peer = false;
    if ((sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
            sock->socket.type == SOCK_DGRAM_ && !sock->socket.net_emul &&
            (sock->socket.protocol == 0 || sock->socket.protocol == IPPROTO_UDP)) {
        struct sockaddr *dest = (struct sockaddr *) &sockaddr;
        if (dest->sa_family == AF_INET && ((struct sockaddr_in *) dest)->sin_port == 0) {
            ((struct sockaddr_in *) dest)->sin_port = htons(SOCK_PORT0_STAND_IN);
            port0_peer = true;
        } else if (dest->sa_family == AF_INET6 && ((struct sockaddr_in6 *) dest)->sin6_port == 0) {
            ((struct sockaddr_in6 *) dest)->sin6_port = htons(SOCK_PORT0_STAND_IN);
            port0_peer = true;
        }
    }

    // Nothing listens at TCP's port 0. Linux finds that out from the other end;
    // the host will not ask.
    if (sock->socket.type == SOCK_STREAM_ && sock->socket.domain != AF_LOCAL_ && sock_tcp_unconnected(sock) &&
            ((((struct sockaddr *) &sockaddr)->sa_family == AF_INET && ((struct sockaddr_in *) &sockaddr)->sin_port == 0) ||
             (((struct sockaddr *) &sockaddr)->sa_family == AF_INET6 && ((struct sockaddr_in6 *) &sockaddr)->sin6_port == 0)))
        return _ECONNREFUSED;

    if (sock_trace_enabled()) {
        int host_flags = sock->real_fd >= 0 ? fcntl(sock->real_fd, F_GETFL, 0) : -1;
        printk("INFO: net connect enter pid=%d comm=%s guest_domain=%d guest_type=%d real=%d family=%d addrlen=%u guest_flags=%#x host_flags=%#x\n",
               current->pid, current->comm, sock->socket.domain, sock->socket.type,
               sock->real_fd, ((struct sockaddr_ *) &sockaddr)->family, sockaddr_len,
               fd_getflags(sock), host_flags);
    }

    int saved_host_flags = -1;
    bool forced_nonblocking_connect = false;
    if (!(fd_getflags(sock) & O_NONBLOCK_) &&
            sock->socket.type == SOCK_STREAM_ &&
            (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_)) {
        // Avoid wedging inside the host kernel on a blocking TCP connect().
        // Start the connection in nonblocking mode, then restore the host fd
        // flags immediately and finish the wait in userspace below.
        saved_host_flags = fcntl(sock->real_fd, F_GETFL, 0);
        if (saved_host_flags >= 0 && !(saved_host_flags & O_NONBLOCK) &&
                fcntl(sock->real_fd, F_SETFL, saved_host_flags | O_NONBLOCK) == 0) {
            forced_nonblocking_connect = true;
        }
    }

    if (sock_is_unix_dgram(sock) && !unix_dgram_may_connect(sock, ((struct sockaddr_un *) &sockaddr)->sun_path))
        return _EPERM;
    const bool host_tcp = sock->socket.type == SOCK_STREAM_ && sock->socket.domain != AF_LOCAL_;
    if (host_tcp)
        atomic_store(&sock->socket.host_connecting, true);
    const bool unix_dgram = sock_host_is_unix_dgram(sock);
    if (unix_dgram)
        host_unix_dgram_lock();
    err = connect(sock->real_fd, (void *) &sockaddr, sockaddr_len);
    if (unix_dgram)
        host_unix_dgram_unlock();
    if (host_tcp && err < 0 && errno != EINPROGRESS && errno != EALREADY && errno != EINTR) {
        const int connect_errno = errno;
        atomic_store(&sock->socket.host_connecting, false);
        errno = connect_errno;
    }
    if (forced_nonblocking_connect) {
        (void) fcntl(sock->real_fd, F_SETFL, saved_host_flags);
        // This restore only runs when the host flags had no O_NONBLOCK to
        // begin with, so it cannot be undoing socket_force_host_nonblock() --
        // but it is a host-flag write, so drop the cache rather than reason
        // about it from a distance.
        sock->host_nonblock = false;
    }
    if (err < 0) {
        int host_errno = host_unreachable_errno((struct sockaddr *) &sockaddr, errno);
        errno = host_errno;
        int mapped_err = unix_host_missing_is_refused(sock, errno_map());
#if defined(__APPLE__)
        // Darwin's connect() says EINVAL for a TCP connection that was
        // refused before the call got as far as waiting -- on loopback the
        // reset can come back that fast, and it then finds the socket already
        // disconnected. Measured on macOS itself: a blocking connect to a
        // closed port beside one just bound returns EINVAL the first time and
        // ECONNREFUSED after, while SO_ERROR says ECONNREFUSED every time.
        // The address was checked before the host was asked, so this EINVAL
        // is not about an argument: it is the refusal, and Linux says so.
        if (host_errno == EINVAL && sock->socket.type == SOCK_STREAM_ && !sock->socket.net_emul &&
                (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_)) {
            int so_error = 0;
            socklen_t so_error_len = sizeof(so_error);
            if (sock_host_so_error(sock->real_fd, &so_error, &so_error_len) == 0 && so_error != 0)
                mapped_err = err_map(so_error);
            else
                mapped_err = _ECONNREFUSED;
        }
#else
        (void) host_errno;
#endif
        // (A listener that closed between the lookup and the call.)
        if (sock->socket.net_emul && mapped_err == _ENOENT)
            mapped_err = _ECONNREFUSED;
        if ((mapped_err == _EINPROGRESS || mapped_err == _EALREADY) &&
                !(fd_getflags(sock) & O_NONBLOCK_)) {
            if (sock_trace_enabled()) {
                printk("INFO: net connect wait pid=%d comm=%s real=%d blocking=1\n",
                       current->pid, current->comm, sock->real_fd);
            }
            mapped_err = socket_finish_blocking_connect(sock);
            if (mapped_err < 0) {
                sock_trace("connect", sock, -1, mapped_err);
                return mapped_err;
            }
            err = 0;
        } else {
            // A bound-but-not-listening (or absent) /dev/log or initctl socket
            // falls back to the built-in sink rather than failing the connect.
            if (sock_devlog_initctl_fallback(sock, connect_devlog_target, connect_initctl_target))
                return 0;
            sock_trace("connect", sock, -1, mapped_err);
            return mapped_err;
        }
    }

#if defined(__APPLE__)
    if (!(fd_getflags(sock) & O_NONBLOCK_) &&
            (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
            sock->socket.type == SOCK_STREAM_ &&
            !socket_tcp_connect_established(sock)) {
        int real_error = 0;
        socklen_t real_error_len = sizeof(real_error);
        if (sock_host_so_error(sock->real_fd, &real_error, &real_error_len) == 0) {
            // A concurrent poll/epoll scan on another thread may have already
            // read-and-cleared SO_ERROR; fall back to what it cached.
            if (real_error == 0 && sock->socket.host_connect_error != 0)
                real_error = sock->socket.host_connect_error;
            if (real_error != 0) {
                sock->socket.host_connect_error = 0;
                int mapped_err = err_map(real_error);
                sock_trace("connect", sock, -1, mapped_err);
                return mapped_err;
            }
        }
        // Darwin can report connect() success before TCP_CONNECTION_INFO
        // catches up. Do not turn a successful connect into ECONNRESET here;
        // later poll/send/recv paths already re-check real socket state.
        sock_trace_tcp_info("connect-postcheck", sock);
    }
#endif

    // Connected (or, nonblocking, as good as): who to, for getpeername.
    if (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_)
        sock->socket.inet_port0_peer = port0_peer;
    if (sock->socket.type != SOCK_STREAM_)
        net_main_connected(sock);
    if (sock_is_icmp(sock) && !sock->socket.net_emul) {
        const struct sockaddr *dest = (const struct sockaddr *) &sockaddr;
        sock->socket.icmp_peer_port = dest->sa_family == AF_UNSPEC ? 0 : ((const struct sockaddr_in *) dest)->sin_port;
        if (sock_is_host_ping(sock) && dest->sa_family != AF_UNSPEC)
            (void) sock_ping_named(sock, 0);
    }
    if (net_emul_stream_port != 0)
        sock->socket.net_emul_dest_port = net_emul_stream_port;
    if (net_emul_stream_port != 0 && atomic_load(&sock->socket.net_tie) == NULL)
        net_emul_paired(sock, sock->socket.net_emul_id, 0, net_emul_id_of(&sockaddr, sockaddr_len));
    if (sock->socket.domain == AF_LOCAL_) {
        unix_cred_take(sock);
        // The listener's credentials are the client's SO_PEERCRED from now
        // on, accepted or not (see unix_listener_register).
        // `sockaddr` is the HOST address here (Darwin's starts with sun_len).
        if (((struct sockaddr *) &sockaddr)->sa_family == AF_UNIX) {
            struct ucred_ listener_cred;
            struct unix_groups *listener_groups = NULL;
            if (unix_listener_cred_for(sock, ((struct sockaddr_un *) &sockaddr)->sun_path, &listener_cred, &listener_groups) &&
                    sock->socket.type != SOCK_DGRAM_) {
                lock(&peer_lock, 0);
                // (Over those of whoever accepted, when that was quicker.)
                unix_peer_cred_set_locked(sock, &listener_cred, listener_groups);
                unlock(&peer_lock);
            }
            unix_groups_put(listener_groups);
        }
        // See fs/fd.h. (AF_UNSPEC never comes here: sock_disconnect.)
        if (sock->socket.type == SOCK_DGRAM_)
            unix_dgram_repoint(sock, ((struct sockaddr_un *) &sockaddr)->sun_path);
        // A real connect(2) succeeds again on an AF_UNIX SOCK_DGRAM socket
        // (reconnecting to a new peer, or dissolving the association) --
        // unlike SOCK_STREAM, where a second connect on an already-connected
        // socket fails with EISCONN before ever reaching this point. unix_peer
        // can therefore legitimately already be set here; break the stale
        // mutual link instead of asserting (observed: this crashed the whole
        // process on a legitimate reconnect during a stress-ng sweep).
        if (sock->socket.unix_peer != NULL) {
            lock(&peer_lock, 0);
            struct fd *old_peer = sock->socket.unix_peer;
            if (old_peer != NULL)
                old_peer->socket.unix_peer = NULL;
            sock->socket.unix_peer = NULL;
            unlock(&peer_lock);
        }
        // Send a pointer to ourselves so the accept side can link unix_peer
        // later, but do not wait for that acknowledgement here. Linux connect()
        // completes once the transport connection exists; waiting for accept()
        // to run can wedge clients on daemons that accept asynchronously.
        //
        // Only connection-oriented sockets do this: a datagram socket has no
        // accept() on the peer to consume the token, so writing it would inject
        // a spurious 8-byte datagram ahead of the application's data (e.g. into
        // a syslogd reading /dev/log). SO_PEERCRED already tolerates the
        // resulting NULL unix_peer for datagram sockets.
        if (sock->socket.type == SOCK_STREAM_ || sock->socket.type == SOCK_SEQPACKET_) {
            int peer_err = unix_socket_send_peer_token(sock);
            if (peer_err < 0) {
                sock_trace("connect", sock, -1, peer_err);
                sock_debug_event("connect-peer-token", sock, -1, peer_err);
                return peer_err;
            }
        }
    }

    sock_trace("connect", sock, err, 0);
    sock_trace_sockaddr("local", sock->real_fd);
    sock_trace_sockaddr("peer", sock->real_fd);
    sock_debug_event("connect", sock, err, 0);
    return err;
}

int_t sys_connect(fd_t sock_fd, addr_t sockaddr_addr, uint_t sockaddr_len) {
    return fasync_wrote(sock_fd, sys_connect_common(sock_fd, sockaddr_addr, sockaddr_len), 0);
}

int_t sys_connect_guest(fd_t sock_fd, guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    return fasync_wrote(sock_fd, sys_connect_common(sock_fd, sockaddr_addr, sockaddr_len), 0);
}

// The host backlog for a guest listen(). An AF_UNIX listener on Linux queues
// backlog + 1 connections, and a blocking connect() beyond that waits for room.
// Darwin queues fewer and refuses the rest at once with ECONNREFUSED, which
// Linux never says to a listener that exists: wlroots listens on the X display
// with a backlog of 1, so with one X client queued the compositor's own
// connect was refused and labwc and Xwayland ended up waiting on each other
// (the desktop froze when Extreme Tux Racer started). Give AF_UNIX the most
// Darwin allows; a connect Linux would have made wait just succeeds. TCP keeps
// the guest's number: both kernels drop a SYN to a full queue and the client
// retries.
int sock_host_backlog(int domain, int backlog) {
    if (domain == AF_LOCAL_)
        return SOMAXCONN;
    return backlog;
}

int_t sys_listen(fd_t sock_fd, int_t backlog) {
    STRACE("listen(%d, %d)", sock_fd, backlog);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == PF_PACKET_)
        return _EOPNOTSUPP;
    // A private network namespace carries nothing between its sockets yet
    // (kernel/net_ns.h), and a listener nobody could ever reach is refused
    // here rather than left waiting -- which is also what makes ECONNREFUSED
    // the truth for a loopback connect there.
    if (sock_net_private_inet(sock) && !sock->socket.net_emul)
        return _EOPNOTSUPP;
    if (sock->socket.net_emul) {
        // A TCP socket there listens on its binding, which is nothing of the
        // host's to rebuild after a suspension. One that never bound is
        // given a port, as Linux gives it.
        if (sock_net_emul_dgram(sock))
            return _EOPNOTSUPP;
        if (!sock->socket.net_emul_bound) {
            int emul_err = net_emul_bind_port(sock, 0, true);
            if (emul_err < 0)
                return emul_err;
        }
        if (listen(sock->real_fd, backlog > 0 ? backlog : 1) < 0)
            return errno_map();
        net_emul_listening(sock);
        sock->socket.listening = true;
        sock->sockrestart.backlog = backlog;    // for a saved session
        return 0;
    }
#if defined(__APPLE__)
    // Linux asks the conflict question again at listen(). Two SO_REUSEADDR
    // sockets may both be BOUND to one address, but only one may listen: the
    // second listen() is EADDRINUSE. Without the question here that fell to
    // the host, which lets 127.0.0.1:P listen beside a 0.0.0.0:P listener
    // when both have SO_REUSEADDR and then hands it the loopback connections
    // -- so binding first and listening second got round the check in bind().
    if (!sock->socket.listening && sock->socket.type == SOCK_STREAM_ &&
            (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
            (sock->socket.bind_deferred || sock->socket.inet_nat_bound)) {
        struct inet_bind_info own = {};
        if (sock_bound_inet_info(sock, &own) && sock_bound_inet_conflicts(sock, &own))
            return _EADDRINUSE;
    }
#endif
    // The bind was deferred so the port would not sit on the host in a state
    // where Darwin swallows connections; this is the moment it must be real.
    int bind_err = sock_bind_materialize(sock);
    if (bind_err < 0)
        return bind_err;
    int err = listen(sock->real_fd, sock_host_backlog(sock->socket.domain, backlog));
    if (err < 0)
        return errno_map();
    sock->socket.listening = true;
    sock->sockrestart.backlog = backlog;
    sockrestart_begin_listen(sock);
    unix_listener_register(sock);
    net_main_open(sock);
    return err;
}

int_t sys_accept(fd_t sock_fd, addr_t sockaddr_addr, addr_t sockaddr_len_addr) {
    return sys_accept4(sock_fd, sockaddr_addr, sockaddr_len_addr, 0);
}

int_t sys_accept_guest(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    return sys_accept4_guest(sock_fd, sockaddr_addr, sockaddr_len_addr, 0);
}

static void put_unix_name(char *sockaddr, dword_t *sockaddr_len, const char *name, size_t name_len);
static int copy_unix_peer_name(char *sockaddr, dword_t *sockaddr_len, struct fd *sock);

static int_t sys_accept4_common(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr, int_t flags) {
    STRACE("accept4(%d, 0x%llx, 0x%llx, %#x)", sock_fd,
            (unsigned long long) sockaddr_addr,
            (unsigned long long) sockaddr_len_addr, flags);
    if (flags & ~(O_CLOEXEC_ | O_NONBLOCK_))
        return _EINVAL;
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == PF_PACKET_)
        return _EOPNOTSUPP;
    // The descriptor first, as Linux reserves it: at RLIMIT_NOFILE this is
    // EMFILE straight away, and a pending connection stays queued rather than
    // being taken and then closed for want of a slot (f_has_room).
    if (!f_has_room())
        return _EMFILE;
    dword_t sockaddr_len = 0;
    if (sockaddr_addr != 0) {
        if (user_get(sockaddr_len_addr, sockaddr_len))
            return _EFAULT;
        // A length is an int, and a negative one is EINVAL (Linux's
        // move_addr_to_user).
        if ((int_t) sockaddr_len < 0)
            return _EINVAL;
    }

    // The host's answer goes into room of the host's largest address,
    // whatever length the guest gave: its length bounds only what is copied
    // back, and the length reported is the address's own, as Linux reports
    // it (Darwin reports 0 when given no room). This was an array of the
    // guest's length, on the host stack.
    dword_t guest_sockaddr_len = sockaddr_len;
    char sockaddr[sizeof(struct sockaddr_storage)];
    sockaddr_len = sizeof(sockaddr);
    int client =0;
    // Hoisted out of the wait block below: the SA_RESTART decision on the
    // error path needs it (a timed accept is never restarted).
    bool has_deadline = false;
    struct timespec deadline = {0};
another:
    if (!sock->socket.listening) {
        // Not a listening socket: the host accept() fails immediately
        // (EINVAL/EOPNOTSUPP) and can never block, so take the direct path.
        // The poll()-based wait below would otherwise hang here: an empty
        // non-listening socket is not readable, but Linux returns the error
        // right away.
        errno = 0;
        client = accept(sock->real_fd, (void *) sockaddr, &sockaddr_len);
        if (client < 0)
            return errno_map();
    } else TASK_MAY_BLOCK {
        // Never block inside the host accept(). Darwin's accept() ignores
        // SO_RCVTIMEO (Linux honors it, per accept(2)), and systemd's
        // userdb/homed workers rely on exactly that: a BLOCKING listener with
        // a receive timeout, where the periodic EAGAIN tick drives the whole
        // worker lifecycle (idle exit, retirement, respawn). Blocked-forever
        // workers wedged systemd-userdbd on device. Instead, keep the host
        // listener nonblocking and emulate the wait with poll(): guest
        // O_NONBLOCK -> immediate EAGAIN; SO_RCVTIMEO armed -> EAGAIN at the
        // deadline; plain blocking -> wait in poll (still interruptible by
        // the SIGUSR1 poke). This also gives Linux thundering-herd semantics:
        // when several tasks accept from one listener, the losers of a race
        // get EAGAIN/poll-again instead of re-blocking in the host kernel.
        //
        // O_NONBLOCK is a property of the open file description in both
        // worlds, and only listeners reach this path, so forcing the host
        // flag on permanently is safe and shared-fd-race-free (unlike a
        // set/restore dance racing sibling accepts on the same description).
        int host_fl = fcntl(sock->real_fd, F_GETFL, 0);
        if (host_fl >= 0 && !(host_fl & O_NONBLOCK))
            (void) fcntl(sock->real_fd, F_SETFL, host_fl | O_NONBLOCK);

        bool guest_nonblock = fd_getflags(sock) & O_NONBLOCK_;
        // The receive timeout lives on the (shared) host description; reading
        // it back at accept time needs no new guest-side state and naturally
        // tracks fork/exec fd inheritance.
        struct timeval rcvtimeo = {0, 0};
        socklen_t rcvtimeo_len = sizeof(rcvtimeo);
        if (getsockopt(sock->real_fd, SOL_SOCKET, SO_RCVTIMEO, &rcvtimeo, &rcvtimeo_len) < 0)
            rcvtimeo = (struct timeval) {0, 0};
        const bool waited = has_deadline;
        has_deadline = !guest_nonblock && (rcvtimeo.tv_sec != 0 || rcvtimeo.tv_usec != 0);
        if (has_deadline && !waited)
            deadline = timed_wait_deadline((struct timespec) {rcvtimeo.tv_sec, (long) rcvtimeo.tv_usec * 1000});

        // A SIGUSR1 poke alone is NOT enough to wake this sleep. SIGUSR1 does
        // not queue and doubles as the TLB/quiesce shootdown poke, and a poke
        // aimed at a thread already blocked inside the host poll() is simply
        // never delivered: measured with N tasks parked in accept(2) and all
        // SIGKILLed, every pthread_kill returned 0 to a distinct, correct,
        // started thread, yet only the first one or two ever ran the handler
        // and the rest slept on with SIGKILL pending. fs/poll.c already
        // defends against this with a bell that stays rung, published below,
        // and fs/real.c with a 100ms timeout. Publishing it lets
        // deliver_signal's existing poll_notify_poke() tear this wait out even
        // when the poke is lost, with no periodic wakeups, so an idle listener
        // still sleeps indefinitely.
        //
        // The rest of the bug class -- the recv and send paths, which blocked
        // directly in the host recvmsg/sendmsg, and socket_wait_ready()'s
        // infinite poll -- got the same treatment afterwards: the host
        // description is kept nonblocking (socket_force_host_nonblock) so all
        // of them wait in socket_wait_ready, which publishes a bell the same way.
        // See socket_kill.c.
        //
        // Created lazily: a guest-O_NONBLOCK accept breaks at the first EAGAIN
        // below and must not pay for a bell it will never wait on.
        int bell = -1;

        // sockrestart_end_listen_wait() and friends take locks that can
        // clobber errno, so the errno to report is carried in fail_errno and
        // restored just before errno_map() below.
        int fail_errno = 0;
        bool retry;
        do {
            retry = false;
            sockrestart_begin_listen_wait(sock);
            errno = 0;
            client = accept(sock->real_fd, (void *) sockaddr, &sockaddr_len);
            int accept_errno = errno;
            sockrestart_end_listen_wait(sock);
            if (client >= 0)
                break;
            fail_errno = accept_errno;
            if (accept_errno == EAGAIN || accept_errno == EWOULDBLOCK) {
                if (guest_nonblock)
                    break; // EAGAIN through to the guest
                int poll_timeout = -1;
                if (has_deadline) {
                    struct timespec now = timespec_now(CLOCK_MONOTONIC);
                    long long remaining_ms =
                        (long long) (deadline.tv_sec - now.tv_sec) * 1000 +
                        (deadline.tv_nsec - now.tv_nsec) / 1000000;
                    if (remaining_ms <= 0)
                        break; // timeout expired: EAGAIN, matching Linux
                    poll_timeout = remaining_ms > INT_MAX ? INT_MAX : (int) remaining_ms;
                }
                // Bounded, like every other host wait in the tree now is -- see
                // the cap in fs/poll.c for what an unbounded one costs when the
                // wake poke is lost. Free here: the loop already treats every
                // return from this poll as "go round and try the accept
                // again", so an expiry needs no handling of its own, and the
                // deadline check above still ends the call on time.
                //
                // A supplied SO_RCVTIMEO is capped as well as a missing one,
                // as socket_wait_ready's is. Only the missing one was, so an
                // accept with a timeout held a checkpoint for whatever was left
                // of it whenever the freezer's wake was lost -- measured with a
                // 4s SO_RCVTIMEO, every freeze lasted until it expired, on
                // arm64 and amd64 alike, and a long one refuses the save.
                int cap_ms = (int) (POLL_WAKE_RECHECK_NS / 1000000L);
                if (poll_timeout < 0 || poll_timeout > cap_ms)
                    poll_timeout = cap_ms;
                if (bell < 0 && (bell = poll_bell_make()) >= 0) {
                    // Same lock deliver_signal_unlocked_locked reads the fd
                    // under, so it can never observe a closed or reused one
                    // (cleared below before close).
                    lock(&current->sighand->lock, 0);
                    current->poll_bell = bell;
                    unlock(&current->sighand->lock);
                }
                struct pollfd pfd[2];
                int npfd = 1;
                pfd[0] = (struct pollfd) { .fd = sock->real_fd, .events = POLLIN };
                if (bell >= 0) {
                    pfd[1] = (struct pollfd) { .fd = bell, .events = POLLIN };
                    npfd = 2;
                }
                sockrestart_begin_listen_wait(sock);
                // Sleep under the same discipline as socket_wait_ready() and
                // fs/poll.c: block SIGUSR1, arm the sigunwind point, re-check
                // for an already-pending guest signal, then force-unblock and
                // wait. This was the one blocking wait in the tree that just
                // called the host poll() bare, which is wrong twice over.
                // Nothing guaranteed SIGUSR1 was unblocked in the host mask
                // (guest sigprocmask only moves the guest mask -- the reason
                // poll.c:746 and socket_blocking_syscall_begin force-unblock),
                // and with no unwind point armed the wake depended entirely on
                // the host poll() returning EINTR. Worse, the pending check and
                // the sleep were not atomic: a poke landing between the
                // accept() EAGAIN above and this poll() ran a handler that did
                // nothing, and the task then slept forever with SIGKILL already
                // pending -- permanently deaf, since further kills only re-sent
                // the same lost poke. `nc -l -p N` survived kill -9 this way
                // (only an incoming connection could still wake it). Same bug
                // class as the raw host write in fs/real.c's realfs_wait_writable.
                sigset_t oldmask;
                int nready, poll_errno;
                if (!socket_blocking_syscall_begin(&oldmask)) {
                    nready = -1;
                    poll_errno = EINTR;
                } else {
                    errno = 0;
                    nready = poll(pfd, npfd, poll_timeout);
                    poll_errno = errno;
                    socket_blocking_syscall_end();
                }
                sockrestart_end_listen_wait(sock);
                // Quieten the bell so a single poke does not leave the
                // next poll instantly readable and spin the retry loop. The
                // wake itself needs no interpretation: the retry re-runs the
                // accept and then socket_blocking_syscall_begin's pre-sleep
                // pending check, which is what actually reports the signal.
                if (npfd == 2 && nready > 0 && (pfd[1].revents & POLLIN))
                    poll_bell_quiet(bell);
                bool resumed = sockrestart_should_restart_listen_wait(1);
                if (nready < 0 && poll_errno == EINTR &&
                        !resumed && socket_guest_signal_pending()) {
                    // A real pending guest signal MUST surface as EINTR so the
                    // guest can run its handler; a purely spurious poke (e.g.
                    // a TLB-shootdown SIGUSR1) or an iOS suspend/resume
                    // sockrestart punt just re-enters the wait. Mirrors
                    // socket_wait_ready()/fs/poll.c; see signal_restart.c and
                    // the stress-ng --syscall one-shot SIGALRM regression for
                    // why a forced restart with a signal pending is wrong.
                    fail_errno = EINTR;
                    break;
                }
                // Readable, timeout-race, punt, or spurious wake: try the
                // accept again; the deadline check above bounds the loop.
                retry = true;
            } else if (accept_errno == EINTR) {
                bool resumed = sockrestart_should_restart_listen_wait(1);
                retry = resumed || !socket_guest_signal_pending();
            }
        } while (retry);
        // Unpublish before closing so a concurrent deliver_signal (which reads
        // the fd under sighand->lock) can never poke a closed or reused fd.
        // Done before restoring fail_errno: lock() can clobber errno.
        if (bell >= 0) {
            lock(&current->sighand->lock, 0);
            current->poll_bell = -1;
            unlock(&current->sighand->lock);
            close(bell);
        }
        if (client < 0)
            errno = fail_errno;
    }
    if (client < 0) {
        // SA_RESTART: accept() is restartable, but not with SO_RCVTIMEO armed
        // (signal(7)) -- restarting would silently extend the guest's timeout.
        int mapped = errno_map();
        if (mapped == _EINTR && has_deadline)
            timed_wait_interrupted(deadline);
        if (mapped == _EINTR)
            mapped = has_deadline ? signal_eintr_no_restart(mapped)
                                  : signal_restart_or_eintr(mapped);
        return mapped;
    }

    // One that the packet filter drops was never here. (The host has said hello for us
    // already, so what the other side sees is that it is cut off.)
    if (net_main_refuses(sock, client, sockaddr)) {
        const struct linger now = {.l_onoff = 1};
        (void) setsockopt(client, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
        close(client);
        sockaddr_len = sizeof(sockaddr);
        goto another;
    }

    // BSD accepted sockets inherit O_NONBLOCK from the listener (which is
    // now kept permanently nonblocking above); Linux accepted sockets start
    // with fresh flags. Strip it -- accept4's own SOCK_NONBLOCK is applied
    // via f_install in sock_fd_create below.
    int client_fl = fcntl(client, F_GETFL, 0);
    if (client_fl >= 0 && (client_fl & O_NONBLOCK))
        (void) fcntl(client, F_SETFL, client_fl & ~O_NONBLOCK);

    // In a private network namespace the peer is a binding (see "Loopback in
    // a private network namespace"), which the host names by a path longer
    // than the guest's sockaddr_in: asked for here, in full, and read back
    // as the loopback address it is. Kept for getpeername too, since the
    // host forgets a peer that has closed.
    char emul_peer[128];
    uint_t emul_peer_len = 0;
    uint16_t emul_peer_port = 0;
    // ...and what it connected to, which is this end's own address.
    bool emul_local_known = false, emul_local_v6 = false, emul_peer_v6 = false;
    uint8_t emul_local[16], emul_peer_bytes[16];
    uint32_t emul_far_id = 0;
    int emul_scope = 0;
    if (sock->socket.net_emul) {
        socklen_t host_len = sizeof(emul_peer);
        memset(emul_peer, 0, sizeof(emul_peer));
        if (getpeername(client, (struct sockaddr *) emul_peer, &host_len) == 0)
            emul_peer_len = host_len;
        emul_far_id = net_emul_id_of(emul_peer, emul_peer_len);
        emul_local_known = net_emul_peer_dst(emul_peer, emul_peer_len, &emul_local_v6, emul_local);
        net_emul_from_host(sock, emul_peer, &emul_peer_len);
        emul_peer_port = ((struct sockaddr_in *) emul_peer)->sin_port;
        emul_peer_v6 = net_emul_addr_bytes(emul_peer, emul_peer_bytes);
        emul_scope = net_emul_scope(emul_peer);
    }
    struct net_main_ends main_ends;
    uint16_t main_port = 0;
    const bool by_tun = net_main_accepting(sock, sockaddr, &sockaddr_len, &main_ends, &main_port);
    if (sockaddr_addr != 0) {
        int err;
        if (sock->socket.net_emul) {
            err = sockaddr_write(sockaddr_addr, emul_peer, guest_sockaddr_len, &emul_peer_len);
            sockaddr_len = emul_peer_len;
        } else if (sock->socket.domain == AF_LOCAL_) {
            // Written once the new socket is linked to its peer, below.
            err = 0;
        } else {
            err = sockaddr_write(sockaddr_addr, sockaddr, guest_sockaddr_len, &sockaddr_len);
        }
        if (err < 0)
            return client;
        if (sock->socket.domain != AF_LOCAL_ && user_put(sockaddr_len_addr, sockaddr_len))
            return _EFAULT;
    }

    // The new socket is set up completely BEFORE it is installed, and never
    // looked up by number afterwards. This installed it, then went back to the
    // table with f_get(client_f) for the AF_LOCAL setup: NULL when the install
    // had failed (the negative errno is no descriptor), and in a threaded
    // process another thread could close or reuse that number in between. The
    // write through the NULL aborted the whole app, three times on bip
    // (2026-10-02) as Wayfire accepted a client -- with ~300 descriptors open,
    // well under its limit, so the window, not EMFILE, is the likelier cause.
    struct fd *client_fd = sock_fd_adopt(client,
            sock->socket.domain, sock->socket.type | flags, sock->socket.protocol);
    // An accepted socket is in its listener's network namespace, whoever
    // called accept.
    if (client_fd != NULL && client_fd->socket.net_ns != sock->socket.net_ns) {
        net_ns_release(client_fd->socket.net_ns);
        client_fd->socket.net_ns = net_ns_retain(sock->socket.net_ns);
    }
    if (client_fd != NULL)
        sockopt_inherit(sock, client_fd);
    if (client_fd != NULL && by_tun)
        net_main_accepted(client_fd, &main_ends, main_port);
    // One that connected and has gone before this has a peer all the same.
    if (client_fd != NULL && sock->socket.domain == AF_LOCAL_)
        client_fd->socket.unix_peer_known = true;
    // ...and, there, has its listener's address: the binding stays the
    // listener's, and this one only reports it.
    if (client_fd != NULL && sock->socket.net_emul) {
        client_fd->socket.net_emul = true;
        memcpy(client_fd->socket.deferred_addr, sock->socket.deferred_addr, sizeof(sock->socket.deferred_addr));
        client_fd->socket.deferred_addr_len = sock->socket.deferred_addr_len;
        client_fd->socket.bind_deferred = sock->socket.bind_deferred;
        client_fd->socket.net_emul_dest_port = emul_peer_port;
        if (emul_scope != 0)
            (void) net_emul_bind_device(client_fd, emul_scope);
        // A listener on the wildcard: this connection's own address is the
        // one the client connected to.
        if (emul_local_known)
            net_emul_connected(client_fd, emul_local_v6, emul_local, emul_peer_bytes);
        client_fd->socket.net_emul_peer_set = true;
        client_fd->socket.net_emul_peer_v6 = emul_peer_v6;
        memcpy(client_fd->socket.net_emul_peer_addr, emul_peer_bytes, 16);
        net_stack_accepted(client_fd, emul_far_id);
        if (atomic_load(&client_fd->socket.net_tie) == NULL)
            net_emul_paired(client_fd, emul_far_id, 1, 0);
    }
    if (client_fd == NULL) {
        close(client);
        return _ENOMEM;
    }

    if (sock->socket.domain == AF_LOCAL_) {
        unix_cred_take(client_fd);
        client_fd->socket.unix_name_len = sock->socket.unix_name_len;
        memcpy(client_fd->socket.unix_name, sock->socket.unix_name, sock->socket.unix_name_len);
        client_fd->socket.unix_peer_pending = true;
        client_fd->socket.unix_peer_off = 0;
        int peer_err = unix_socket_finish_peer(client_fd);
        if (peer_err < 0 && peer_err != _EAGAIN)
            STRACE("accept4(%d) deferred unix peer link err=%d", sock_fd, peer_err);
        // The client's name, which is its family alone if it has not taken one.
        if (sockaddr_addr != 0) {
            char peer_addr[offsetof(struct sockaddr_, data) + UNIX_NAME_MAX_];
            dword_t peer_len = sizeof(peer_addr);
            if (copy_unix_peer_name(peer_addr, &peer_len, client_fd) < 0)
                put_unix_name(peer_addr, &peer_len, NULL, 0);
            if (user_write(sockaddr_addr, peer_addr, peer_len < guest_sockaddr_len ? peer_len : guest_sockaddr_len) ||
                    user_put(sockaddr_len_addr, peer_len)) {
                fd_close(client_fd);
                return _EFAULT;
            }
        }
    }

    // On failure f_install closes the descriptor, and with it the host socket.
    return f_install(client_fd, (sock->socket.type | flags) & ~SOCKET_TYPE_MASK);
}

int_t sys_accept4(fd_t sock_fd, addr_t sockaddr_addr, addr_t sockaddr_len_addr, int_t flags) {
    return sys_accept4_common(sock_fd, sockaddr_addr, sockaddr_len_addr, flags);
}

int_t sys_accept4_guest(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr, int_t flags) {
    return sys_accept4_common(sock_fd, sockaddr_addr, sockaddr_len_addr, flags);
}

static void put_unix_name(char *sockaddr, dword_t *sockaddr_len, const char *name, size_t name_len) {
    struct sockaddr_ *fake_addr = (void *) sockaddr;
    fake_addr->family = PF_LOCAL_;

    size_t data_len = *sockaddr_len - offsetof(struct sockaddr_, data);
    if (name_len > data_len)
        name_len = data_len;
    memset(fake_addr->data, 0, data_len);
    if (name_len != 0)
        memcpy(fake_addr->data, name, name_len);
    *sockaddr_len = offsetof(struct sockaddr_, data) + name_len;
}

static void copy_unix_name(char *sockaddr, dword_t *sockaddr_len, struct fd *sock) {
    put_unix_name(sockaddr, sockaddr_len, sock->socket.unix_name, sock->socket.unix_name_len);
}

static int copy_unix_peer_name(char *sockaddr, dword_t *sockaddr_len, struct fd *sock) {
    int err = unix_socket_finish_peer(sock);
    if (err < 0 && err != _ENOTCONN)
        return err;

    lock(&peer_lock, 0);
    struct fd *peer = sock->socket.unix_peer;
    if (peer != NULL)
        copy_unix_name(sockaddr, sockaddr_len, peer);
    bool left = peer == NULL && sock->socket.unix_peer_known;
    if (left)
        put_unix_name(sockaddr, sockaddr_len, sock->socket.unix_peer_name, sock->socket.unix_peer_name_len);
    unlock(&peer_lock);

    return peer == NULL && !left ? _ENOTCONN : 0;
}

// The length getsockname reports for a socket with no address. These are
// Linux's sockaddr sizes, which are ABI constants and identical on every
// architecture AOK emulates -- 16 for sockaddr_in, 28 for sockaddr_in6, and
// for an unnamed unix socket just the two-byte family.
static dword_t sock_ckpt_hungup_addr_len(int domain) {
    switch (domain) {
        case AF_INET_: return 16;
        case AF_INET6_: return 28;
    }
    return 2;
}

// A raw socket's port is its protocol (inet_num, in Linux's raw_bind and
// inet_create), whatever a bind said; and one that is connected leaves from the
// address that reaches its peer, which Darwin does not fill in.
static void sock_raw_name(struct fd *sock, char *name) {
    if (sock->socket.type != SOCK_RAW_ || (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_))
        return;
    struct sockaddr_in *in = (struct sockaddr_in *) name;
    in->sin_port = htons((uint16_t) sock->socket.protocol);
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    struct host_reach reach;
    if (in->sin_family == AF_INET && in->sin_addr.s_addr == htonl(INADDR_ANY) && !sock->socket.net_emul && sock->real_fd >= 0 &&
            getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) == 0 && peer.sin_family == AF_INET &&
            host_reaches(false, (const uint8_t *) &peer.sin_addr, &reach))
        memcpy(&in->sin_addr, reach.own ? (const void *) &peer.sin_addr : reach.src, 4);
}

static int_t sys_getsockname_common(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    STRACE("getsockname(%d, 0x%llx, 0x%llx)", sock_fd,
            (unsigned long long) sockaddr_addr,
            (unsigned long long) sockaddr_len_addr);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    dword_t sockaddr_len;
    if (user_get(sockaddr_len_addr, sockaddr_len))
        return _EFAULT;
    if ((int_t) sockaddr_len < 0)
        return _EINVAL;
    // A fixed-size local scratch buffer, deliberately NOT sized by the
    // guest-requested sockaddr_len (which real callers may legitimately pass
    // as 0, or anything smaller than sizeof(sa_family_t), to probe the
    // required length -- getsockname/getpeername truncate on a too-small
    // buffer rather than erroring). copy_unix_name and sockaddr_write below
    // both read/write a family field at the front of this buffer before any
    // truncation is applied; sizing it by the untrusted guest length made
    // that an uninitialized-read (generic path) or, for copy_unix_name, an
    // unsigned-underflow-driven out-of-bounds memset/memcpy (PF_LOCAL path)
    // whenever the guest asked for a very small buffer.
    char sockaddr[sizeof(struct sockaddr_storage)];

    // A deferred bind is not on the host yet, so the host has no name to give
    // -- answer from what bind() was told. Through sockaddr_write, NOT a raw
    // copy: what we stored is in HOST layout (sockaddr_read_bind converted it
    // on the way in), and Darwin's sockaddr_in starts with a one-byte sin_len
    // where Linux has a two-byte family. Writing those bytes back unconverted
    // handed the guest a mangled address -- python's http.server read the
    // host part of getsockname() as an int and died in socket.getfqdn().
    // Rebuilt by a checkpoint restore with no address of its own. The host
    // descriptor underneath is an anonymous socketpair end, so asking the host
    // would tell the guest that its AF_INET socket is an unnamed AF_UNIX one.
    // Answer with the family the guest knows it by and a zero address -- the
    // state an unbound socket of that family is genuinely in.
    if (sock->socket.ckpt_hungup) {
        dword_t real_len = sock_ckpt_hungup_addr_len(sock->socket.domain);
        memset(sockaddr, 0, sizeof(sockaddr));
        // Guest layout, written directly: the family is the first two bytes of
        // every Linux sockaddr and the rest is zero, so there is nothing for
        // sockaddr_write to convert.
        uint16_t family = (uint16_t) sock->socket.domain;
        memcpy(sockaddr, &family, sizeof(family));
        dword_t write_len = real_len < sockaddr_len ? real_len : sockaddr_len;
        if (user_write(sockaddr_addr, sockaddr, write_len))
            return _EFAULT;
        if (user_put(sockaddr_len_addr, real_len))
            return _EFAULT;
        return 0;
    }

    // An unbound socket of a private network namespace has the address any
    // unbound inet socket has: none. (Its host socket would say "an unnamed
    // AF_UNIX socket".)
    if (sock->socket.net_emul && !sock->socket.bind_deferred) {
        dword_t real_len = 0;
        memset(sockaddr, 0, sizeof(sockaddr));
        net_emul_from_host(sock, sockaddr, &real_len);
        if (sock->socket.domain == AF_INET6_)
            memset(&((struct sockaddr_in6 *) sockaddr)->sin6_addr, 0, sizeof(struct in6_addr));
        else
            ((struct sockaddr_in *) sockaddr)->sin_addr.s_addr = htonl(INADDR_ANY);
        sock_raw_name(sock, sockaddr);
        int err = sockaddr_write(sockaddr_addr, sockaddr, sockaddr_len, &real_len);
        if (err < 0)
            return err;
        if (user_put(sockaddr_len_addr, real_len))
            return _EFAULT;
        return 0;
    }

    if (sock->socket.bind_deferred) {
        dword_t real_len = sock->socket.deferred_addr_len;
        if (real_len > sizeof(sockaddr))
            real_len = sizeof(sockaddr);
        memcpy(sockaddr, sock->socket.deferred_addr, real_len);
        sock_raw_name(sock, sockaddr);
        int err = sockaddr_write(sockaddr_addr, sockaddr, sockaddr_len, &real_len);
        if (err < 0)
            return err;
        if (user_put(sockaddr_len_addr, real_len))
            return _EFAULT;
        return 0;
    }

    if (sock->socket.domain == PF_PACKET_) {
        struct sockaddr_ll_ name;
        dword_t real_len;
        packet_name(sock, &name, &real_len);
        const int err = packet_addr_write(sockaddr_addr, &name, sockaddr_len, real_len);
        return err < 0 ? err : user_put(sockaddr_len_addr, real_len) ? _EFAULT : 0;
    }
    if (sock->socket.domain == AF_NETLINK_) {
        if (sockaddr_len < sizeof(struct sockaddr_nl_))
            return _EINVAL;
        struct sockaddr_nl_ *addr = (struct sockaddr_nl_ *) sockaddr;
        *addr = (struct sockaddr_nl_) {
            .nl_family = AF_NETLINK_,
            .nl_pid = sock->socket.netlink_port_id,
            .nl_groups = sock->socket.netlink_groups,
        };
        sockaddr_len = sizeof(*addr);
        if (user_write(sockaddr_addr, sockaddr, sockaddr_len))
            return _EFAULT;
        if (user_put(sockaddr_len_addr, sockaddr_len))
            return _EFAULT;
        return 0;
    }

    // if this is a unix socket, return the same string passed to bind
    if (sock->socket.domain == PF_LOCAL_) {
        dword_t real_len = sizeof(sockaddr);
        copy_unix_name(sockaddr, &real_len, sock);
        dword_t write_len = real_len < sockaddr_len ? real_len : sockaddr_len;
        if (user_write(sockaddr_addr, sockaddr, write_len))
            return _EFAULT;
        if (user_put(sockaddr_len_addr, real_len))
            return _EFAULT;
        return 0;
    }

    dword_t real_len = sizeof(sockaddr);
    int res = getsockname(sock->real_fd, (void *) sockaddr, &real_len);
    if (res < 0)
        return errno_map();

    if (sock_is_host_ping(sock))
        ((struct sockaddr_in *) sockaddr)->sin_port = sock->socket.ping_id;
    if (sock->socket.inet_nat_bound) {
        // Report the guest-visible endpoint, not the NAT'd host one --
        // see inet_nat_bind_fallback.
        struct sockaddr_in *sin = (struct sockaddr_in *) sockaddr;
        if (sin->sin_family == AF_INET) {
            sin->sin_addr.s_addr = sock->socket.inet_nat_bound_addr;
            sin->sin_port = sock->socket.inet_nat_bound_port;
        }
    }
    net_main_local_name(sock, sockaddr);
    sock_raw_name(sock, sockaddr);

    int err = sockaddr_write(sockaddr_addr, sockaddr, sockaddr_len, &real_len);
    if (err < 0)
        return err;
    if (user_put(sockaddr_len_addr, real_len))
        return _EFAULT;
    return res;
}

int_t sys_getsockname(fd_t sock_fd, addr_t sockaddr_addr, addr_t sockaddr_len_addr) {
    return sys_getsockname_common(sock_fd, sockaddr_addr, sockaddr_len_addr);
}

int_t sys_getsockname_guest(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    return sys_getsockname_common(sock_fd, sockaddr_addr, sockaddr_len_addr);
}

int_t sys_getpeername_common(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    STRACE("getpeername(%d, 0x%llx, 0x%llx)", sock_fd,
            (unsigned long long) sockaddr_addr,
            (unsigned long long) sockaddr_len_addr);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == PF_PACKET_)
        return _EOPNOTSUPP;
    dword_t sockaddr_len;
    if (user_get(sockaddr_len_addr, sockaddr_len))
        return _EFAULT;
    // Connected to port 0 (see sys_connect_common): Linux has no peer to
    // name, and says so.
    if (sock->socket.inet_port0_peer)
        return _ENOTCONN;
    // See the matching comment in sys_getsockname_common: this must be a
    // fixed-size buffer, not one sized by the untrusted guest-requested
    // length. stress-ng's --sock stressor's getpeername() calls with a
    // small/zero-sized buffer were tripping exactly this: copy_unix_name and
    // sockaddr_write read a family field at the front of the buffer before
    // any truncation happened, which was uninitialized (or, for
    // copy_unix_name's unsigned length subtraction, drove an out-of-bounds
    // write) whenever the guest's requested length was too small to hold it.
    char sockaddr[sizeof(struct sockaddr_storage)];

    // A restore rebuilt this one with its peer already gone, which is what
    // ENOTCONN means. Asking the host would name the closed socketpair end.
    if (sock->socket.ckpt_hungup && !sock->socket.unix_peer_known)
        return _ENOTCONN;

    // A length is an int. One less than nothing is looked at when there is a
    // name to give, so a socket with no peer says that.
    if ((int_t) sockaddr_len < 0) {
        dword_t real_len = sizeof(sockaddr);
        if (sock->socket.domain == PF_LOCAL_) {
            int err = copy_unix_peer_name(sockaddr, &real_len, sock);
            if (err < 0)
                return err;
        } else if (sock->socket.net_emul ? sock->socket.net_emul_dest_port == 0 :
                sock->real_fd >= 0 && getpeername(sock->real_fd, (void *) sockaddr, &real_len) < 0) {
            return _ENOTCONN;
        }
        return _EINVAL;
    }

    if (sock->socket.domain == AF_NETLINK_) {
        if (sockaddr_len < sizeof(struct sockaddr_nl_))
            return _EINVAL;
        struct sockaddr_nl_ sockaddr = {
            .nl_family = AF_NETLINK_,
            .nl_pid = 0,
            .nl_groups = 0,
        };
        dword_t out_len = sizeof(sockaddr);
        if (user_write(sockaddr_addr, &sockaddr, sizeof(sockaddr)))
            return _EFAULT;
        if (user_put(sockaddr_len_addr, out_len))
            return _EFAULT;
        return 0;
    }

    if (sock->socket.domain == PF_LOCAL_) {
        dword_t real_len = sizeof(sockaddr);
        int err = copy_unix_peer_name(sockaddr, &real_len, sock);
        if (err < 0)
            return err;
        dword_t write_len = real_len < sockaddr_len ? real_len : sockaddr_len;
        if (user_write(sockaddr_addr, sockaddr, write_len))
            return _EFAULT;
        if (user_put(sockaddr_len_addr, real_len))
            return _EFAULT;
        return 0;
    }

    // A connected socket of a private network namespace: the port connect()
    // or accept() recorded, on the namespace's loopback. Not asked of the
    // host, which names the peer by a path and forgets it when it closes.
    if (sock->socket.net_emul) {
        if (sock->socket.net_emul_dest_port == 0 || net_stack_no_peer(sock) || net_emul_pair_over(sock))
            return _ENOTCONN;
        struct sockaddr_un none = {0};
        dword_t real_len = 0;
        memcpy(sockaddr, &none, sizeof(none));
        uint16_t port = sock->socket.net_emul_icmp ? sock->socket.icmp_peer_port : sock->socket.net_emul_dest_port;
        if (port == 0)
            return _ENOTCONN;
        if (sock->socket.net_emul_peer_set)
            net_emul_write_addr(sock, sockaddr, &real_len, sock->socket.net_emul_peer_v6,
                    sock->socket.net_emul_peer_addr, port);
        else
            net_emul_from_host(sock, sockaddr, &real_len);
        ((struct sockaddr_in *) sockaddr)->sin_port = port;
        int err = sockaddr_write(sockaddr_addr, sockaddr, sockaddr_len, &real_len);
        if (err < 0)
            return err;
        if (user_put(sockaddr_len_addr, real_len))
            return _EFAULT;
        return 0;
    }

    dword_t real_len = sizeof(sockaddr);
    int res = getpeername(sock->real_fd, (void *) sockaddr, &real_len);
    if (res < 0) {
        // The host call above always uses our own valid, full-size local
        // buffer -- never the guest's requested addrlen -- so a host EINVAL
        // here can't be a bad-addrlen complaint (Linux's only documented
        // EINVAL case for this syscall). It's a Darwin-specific quirk: a TCP
        // socket that's still logically connected from Linux's point of view
        // (e.g. after a local shutdown(), or occasionally when the peer's
        // connection state changes concurrently -- stress-ng's --sock
        // stressor hits this once per several thousand connect/getpeername
        // iterations) but that Darwin's getpeername refuses with EINVAL
        // where Linux would either still succeed or report ENOTCONN. Map it
        // to ENOTCONN -- at minimum a real Linux errno for this call, and
        // exactly right for the concurrent-disconnect race.
        if (errno == EINVAL)
            return _ENOTCONN;
        return errno_map();
    }
    // To Linux an ICMP socket is connected to the port it was given, or, with
    // none, for getpeername to nothing.
    if (sock_is_icmp(sock)) {
        if (sock->socket.icmp_peer_port == 0)
            return _ENOTCONN;
        ((struct sockaddr_in *) sockaddr)->sin_port = sock->socket.icmp_peer_port;
    }

    if (sock->socket.inet_nat_peer) {
        // Report the endpoint the guest connected to, not the NAT'd host
        // one it was silently rewritten to -- see inet_nat_rewrite_dest.
        struct sockaddr_in *sin = (struct sockaddr_in *) sockaddr;
        if (sin->sin_family == AF_INET) {
            sin->sin_addr.s_addr = sock->socket.inet_nat_peer_addr;
            sin->sin_port = sock->socket.inet_nat_peer_port;
        }
    }
    net_main_peer_name(sock, sockaddr);

    int err = sockaddr_write(sockaddr_addr, sockaddr, sockaddr_len, &real_len);
    if (err < 0)
        return err;
    if (user_put(sockaddr_len_addr, real_len))
        return _EFAULT;
    return res;
}

int_t sys_getpeername(fd_t sock_fd, addr_t sockaddr_addr, addr_t sockaddr_len_addr) {
    return sys_getpeername_common(sock_fd, sockaddr_addr, sockaddr_len_addr);
}

int_t sys_getpeername_guest(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    return sys_getpeername_common(sock_fd, sockaddr_addr, sockaddr_len_addr);
}

static int_t sys_socketpair_common(dword_t domain, dword_t type, dword_t protocol, guest_addr_t sockets_addr) {
    STRACE("socketpair(%d, %d, %d, 0x%llx)", domain, type, protocol,
            (unsigned long long) sockets_addr);
    int real_domain = sock_family_to_real(domain);
    if (real_domain < 0)
        return _EAFNOSUPPORT;
    // Both halves of the type word: the low bits name a socket type, the high
    // bits are SOCK_NONBLOCK/SOCK_CLOEXEC and nothing else. Linux checks the
    // flag half first, which is why socket(AF_INET, 99, 0) is EINVAL even
    // though 99 & SOCK_TYPE_MASK is a perfectly good type.
    if (type & ~(SOCKET_TYPE_MASK | SOCK_NONBLOCK_ | SOCK_CLOEXEC_))
        return _EINVAL;
    switch (type & SOCKET_TYPE_MASK) {
        case SOCK_STREAM_: case SOCK_DGRAM_:
        case SOCK_RAW_: case SOCK_SEQPACKET_:
            break;
        default:
            return _EINVAL;
    }
    if (domain == PF_LOCAL_) {
        if (protocol != 0 && protocol != PF_LOCAL_)
            return _EPROTONOSUPPORT;
        protocol = 0;
    }
    int real_type = sock_type_to_real(type, protocol);
    if (real_type < 0)
        return _EPROTONOSUPPORT;

    int sockets[2];
    int err;
    if (seqpacket_denied_by_host(domain, type, protocol)) {
        err = -1;
        errno = EPERM;
    } else {
        err = socketpair(real_domain, real_type, protocol, sockets);
    }
#if defined(__APPLE__)
    if (err < 0 && unix_seqpacket_fallback_needed(domain, type, protocol, errno))
        err = socketpair(real_domain, SOCK_STREAM, protocol, sockets);
#endif
    if (err < 0)
        return errno_map();

    // Do NOT hold peer_lock across sock_fd_create: its failure path
    // (f_install with the fd table full) calls fd_close -> sock_close, which
    // takes peer_lock itself -- a self-deadlock on this non-recursive lock.
    // stress-ng --sockpair exhausts fds by design and hit this every run,
    // freezing the whole process (every other socketpair/sock_close/kill
    // piled up behind the dead lock holder). The host socketpair() above is
    // already fully connected, so the only window this opens is iSH's own
    // unix_peer metadata lagging until the lock below -- harmless next to a
    // guaranteed deadlock.
    int fake_sockets[2];
    // sock_fd_create consumes the host socket it is given, success or not.
    err = fake_sockets[0] = sock_fd_create(sockets[0], domain, type, protocol);
    if (fake_sockets[0] < 0) {
        close(sockets[1]);
        return err;
    }
    err = fake_sockets[1] = sock_fd_create(sockets[1], domain, type, protocol);
    if (fake_sockets[1] < 0)
        goto close_fake_0;
    struct fd *sock1 = f_get(fake_sockets[0]);
    struct fd *sock2 = f_get(fake_sockets[1]);
    unix_cred_take(sock1);
    unix_cred_take(sock2);
    lock(&peer_lock, 0);
    sock1->socket.unix_peer = sock2;
    sock2->socket.unix_peer = sock1;
    unix_peer_cred_set_locked(sock1, &sock2->socket.unix_cred, sock2->socket.unix_groups);
    unix_peer_cred_set_locked(sock2, &sock1->socket.unix_cred, sock1->socket.unix_groups);
    sock1->socket.dgram_peer_set = sock1->socket.type == SOCK_DGRAM_;
    sock2->socket.dgram_peer_set = sock2->socket.type == SOCK_DGRAM_;
    unlock(&peer_lock);

    err = _EFAULT;
    if (user_put(sockets_addr, fake_sockets))
        goto close_fake_1;

    STRACE(" [%d, %d]", fake_sockets[0], fake_sockets[1]);
    return 0;

    // The descriptors own the host sockets: closing them closes those, and
    // closing sockets[] as well closed each host number twice.
close_fake_1:
    sys_close(fake_sockets[1]);
close_fake_0:
    sys_close(fake_sockets[0]);
    return err;
}

int_t sys_socketpair(dword_t domain, dword_t type, dword_t protocol, addr_t sockets_addr) {
    return sys_socketpair_common(domain, type, protocol, sockets_addr);
}

int_t sys_socketpair_guest(dword_t domain, dword_t type, dword_t protocol, guest_addr_t sockets_addr) {
    return sys_socketpair_common(domain, type, protocol, sockets_addr);
}

// A stream's bytes go to its peer, wherever a sendto or sendmsg says: TCP looks
// at a destination only to open a connection with it (MSG_FASTOPEN).
bool inet_stream_ignores_dest(const struct fd *sock) {
    return (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
            sock->socket.type == SOCK_STREAM_;
}

// 0 if there is an address of that length to read, which is all that is asked of
// one that is then ignored.
int sock_addr_readable(guest_addr_t addr, uint_t len) {
    char bytes[sizeof(struct sockaddr_storage)];
    if ((int_t) len < 0 || len > sizeof(bytes))
        return _EINVAL;
    return user_read(addr, bytes, len) ? _EFAULT : 0;
}

static int_t sys_sendto_common(fd_t sock_fd, guest_addr_t buffer_addr, dword_t len, dword_t flags,
        guest_addr_t sockaddr_addr, dword_t sockaddr_len) {
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == AF_LOCAL_) {
        int peer_err = unix_socket_finish_peer(sock);
        if (peer_err < 0)
            return peer_err;
    }
    // One call moves at most SOCK_MAX_IO, as read and write do (kernel/fs.c):
    // a stream takes that much and says so, and a message that long is one no
    // socket carries. The length is 32 bits here, so len + 1 was 0 for
    // 0xffffffff and the copy below had no room at all.
    if (len > SOCK_MAX_IO) {
        if (sock->socket.type != SOCK_STREAM_)
            return _EMSGSIZE;
        len = SOCK_MAX_IO;
    }
    char *buffer = malloc((size_t) len + 1);
    if (buffer == NULL)
        return _ENOMEM;
    if (user_read(buffer_addr, buffer, len)) {
        free(buffer);
        return _EFAULT;
    }
    buffer[len] = '\0';
    STRACE("sendto(%d, \"%.100s\", %d, %d, 0x%x, %d)", sock_fd, buffer, len, flags, sockaddr_addr, sockaddr_len);
    int real_flags = sock_flags_to_real(flags);
    int err = _EINVAL;
    if (real_flags < 0)
        goto error;
    // A socket that fell back to the built-in /dev/log or initctl sink (no real
    // listener at connect time) discards its writes.
    if (sock_is_devlog_sink(sock) || sock_is_initctl_sink(sock)) {
        free(buffer);
        return len;
    }
    // A connectionless sendto() to /dev/log or initctl delivers for real if a
    // daemon is bound there, and otherwise falls back to discarding.
    bool sendto_devlog_fallback = sock->socket.domain == AF_LOCAL_ &&
        (guest_sockaddr_is_devlog(sockaddr_addr, sockaddr_len) ||
         guest_sockaddr_is_initctl(sockaddr_addr, sockaddr_len));
    if (sock->socket.domain == PF_PACKET_) {
        uint8_t to[sizeof(struct sockaddr_storage)] = {0};
        err = sockaddr_addr == 0 ? 0 : sock_addr_refused(sock, sockaddr_addr, sockaddr_len, true);
        if (err == 0 && sockaddr_addr != 0 && user_read(sockaddr_addr, to, sockaddr_len))
            err = _EFAULT;
        if (err == 0)
            err = (int) packet_send(sock, buffer, len, sockaddr_addr != 0 ? to : NULL, sockaddr_len);
        free(buffer);
        return err;
    }
    // A SEQPACKET send ignores an address, as sendmsg does.
    bool unix_seqpacket = sock_is_unix_seqpacket(sock);
    if (unix_seqpacket)
        sockaddr_addr = 0;
    if (sockaddr_addr != 0) {
        // Nor does TCP look at one, but it is read before TCP is asked.
        if (inet_stream_ignores_dest(sock)) {
            err = sock_addr_readable(sockaddr_addr, sockaddr_len);
            sockaddr_addr = 0;
        } else {
            err = sock_addr_refused(sock, sockaddr_addr, sockaddr_len, true);
        }
        if (err < 0)
            goto error;
    }
    // Connected to port 0, which the host could only stand in for: Linux
    // sends to port 0, where nothing listens, so this is sent as far as the
    // sender is told, and nothing reaches the stand-in (sys_connect_common).
    if (!sockaddr_addr && sock->socket.inet_port0_peer) {
        free(buffer);
        return len;
    }
    struct sockaddr_max_ sockaddr;
    if (sockaddr_addr) {
        err = sockaddr_read(sockaddr_addr, &sockaddr, &sockaddr_len);
        if (err < 0) {
            if (sendto_devlog_fallback) {
                free(buffer);
                return len;
            }
            goto error;
        }
        err = sock_net_dest_gate(sock, &sockaddr);
        if (err < 0)
            goto error;
        if (sock->socket.domain == AF_INET_ && !sock->socket.net_emul)
            inet_nat_rewrite_dest(sock, &sockaddr);
    }
    if (sock->socket.net_emul_icmp) {
        ssize_t sent = net_emul_icmp_send(sock, buffer, len, sockaddr_addr != 0 ? &sockaddr : NULL);
        free(buffer);
        return (int_t) sent;
    }
    if (sock->socket.net_emul) {
        // Loopback in a private network namespace: the destination is a
        // binding there, or nothing.
        enum net_emul_to to;
        struct net_fwd_path path;
        err = net_emul_send_dest(sock, sockaddr_addr != 0, &sockaddr, &sockaddr_len, 0, &to, &path);
        if (err == 0 && to == NET_EMUL_TO_STACK)
            err = net_stack_udp_path(&path, buffer, len);
        if (err < 0)
            goto error;
        if (net_packet_any() && (to == NET_EMUL_TO_NOBODY || to == NET_EMUL_TO_ADDR))
            net_packet_datagram(&path.from, buffer, len);
        if (to == NET_EMUL_TO_NOBODY)
            net_emul_lost(&path, buffer, len);
        if (to == NET_EMUL_TO_NOBODY || to == NET_EMUL_TO_STACK) {
            free(buffer);
            return len;
        }
        // (Only asked from here on whether there is one.)
        sockaddr_addr = to == NET_EMUL_TO_ADDR ? 1 : 0;
    }

    if (sock->socket.domain == AF_NETLINK_) {
        struct iovec iov = {
            .iov_base = buffer,
            .iov_len = len,
        };
        struct msghdr msg = {
            .msg_name = sockaddr_addr ? (void *) &sockaddr : NULL,
            .msg_namelen = sockaddr_len,
            .msg_iov = &iov,
            .msg_iovlen = 1,
        };
        err = netlink_handle_sendmsg(sock, &msg);
        free(buffer);
        return err;
    }

    err = sock->socket.net_emul ? 0 : sock_errq_pending(sock);
    if (err != 0)
        goto error;
    if (sock_is_host_ping(sock)) {
        struct iovec iov = {.iov_base = buffer, .iov_len = len};
        err = sock_ping_request(sock, &iov, 1);
        if (err < 0)
            goto error;
    }
    if (sock_is_icmp(sock)) {
        struct iovec iov = {.iov_base = buffer, .iov_len = len};
        err = net_main_send_icmp(sock, &iov, 1, sockaddr_addr != 0 ? &sockaddr : NULL);
        if (err != NET_MAIN_HOSTS)
            goto error;
    }

    if (inet_dgram_send_wanted(sock, (int_t) flags, NULL)) {
        struct iovec iov = {.iov_base = buffer, .iov_len = len};
        err = inet_dgram_send(sock, &iov, 1, sockaddr_addr != 0 ? &sockaddr : NULL, sockaddr_len,
                (int_t) flags, NULL);
        free(buffer);
        return err;
    }

    // AF_LOCAL datagrams carry the sender's guest creds in-band; see
    // struct unix_dgram_cred_hdr.
    bool unix_dgram = sock_is_unix_dgram(sock);
    struct unix_dgram_cred_hdr dgram_hdr;
    struct iovec dgram_iov[2];
    struct msghdr dgram_msg = {};
    if (unix_dgram) {
        unix_dgram_cred_hdr_fill(sock, &dgram_hdr);
        dgram_iov[0] = (struct iovec) {.iov_base = &dgram_hdr, .iov_len = sizeof(dgram_hdr)};
        dgram_iov[1] = (struct iovec) {.iov_base = buffer, .iov_len = len};
        dgram_msg.msg_iov = dgram_iov;
        dgram_msg.msg_iovlen = 2;
        if (sockaddr_addr != 0) {
            dgram_msg.msg_name = (void *) &sockaddr;
            dgram_msg.msg_namelen = sockaddr_len;
        }
    }
    if (unix_dgram_too_long(sock, len)) {
        free(buffer);
        return _EMSGSIZE;
    }
    err = net_stack_ready(sock, !socket_call_is_blocking(sock, real_flags));
    if (err < 0)
        goto error;
    ssize_t res = 0;
    // A blocking send on a byte stream does not return until the whole request
    // is queued. The host used to run that loop for us; now that the host call
    // is nonblocking so a fatal signal can reach this task, the loop is ours.
    // Only streams: a datagram send is all-or-nothing.
    bool send_all = socket_call_is_blocking(sock, real_flags) && socket_is_stream(sock);
    bool udp = sock_is_udp(sock);
    size_t sent = 0;
    struct socket_io_wait wait = {};
    socket_force_host_nonblock(sock);
    TASK_MAY_BLOCK {
        while (1) {
            errno = 0;
            if (unix_dgram) {
                res = unix_dgram_host_sendmsg(sock, &dgram_msg, real_flags);
            } else if (unix_seqpacket) {
                struct iovec whole = {.iov_base = buffer, .iov_len = len};
                struct msghdr one = {.msg_iov = &whole, .msg_iovlen = 1};
                res = unix_seqpacket_sendmsg(sock, &one, real_flags, 0, NULL);
            } else if (udp) {
                struct iovec whole = {.iov_base = buffer, .iov_len = len};
                struct msghdr one = {
                    .msg_name = sockaddr_addr != 0 ? (void *) &sockaddr : NULL,
                    .msg_namelen = sockaddr_addr != 0 ? sockaddr_len : 0,
                    .msg_iov = &whole, .msg_iovlen = 1,
                };
                res = udp_host_sendmsg(sock, &one, real_flags);
            } else if (sockaddr_addr == 0) {
                res = send(sock->real_fd, buffer + sent, len - sent, real_flags);
                if (res < 0 && net_emul_pair_takes(sock, errno))
                    res = (ssize_t) (len - sent);
            } else {
                res = sendto(sock->real_fd, buffer + sent, len - sent, real_flags,
                             (void *) &sockaddr, sockaddr_len);
                if (res < 0 && errno == EISCONN && sock_is_icmp(sock)) {
                    struct iovec whole = {.iov_base = buffer, .iov_len = len};
                    const struct msghdr one = {.msg_name = (void *) &sockaddr, .msg_namelen = sockaddr_len, .msg_iov = &whole, .msg_iovlen = 1};
                    res = sock_icmp_past_peer(sock, &one, real_flags);
                }
                if (res < 0)
                    errno = host_unreachable_errno((struct sockaddr *) &sockaddr, errno);
            }
            if (res >= 0) {
                if (!send_all)
                    break;
                sent += (size_t) res;
                if (res == 0 || sent >= len) {
                    res = (ssize_t) sent;
                    break;
                }
                int wait_err = socket_wait_ready(sock, POLLOUT, &wait);
                if (wait_err < 0) {
                    res = (ssize_t) sent; // interrupted mid-send: partial count
                    break;
                }
                continue;
            }
            unix_dgram_queue_full(sock, &wait);
            if (socket_should_retry_io_eintr(sock, real_flags))
                continue;
            if (socket_should_retry_io_eagain(sock, real_flags)) {
                int wait_err = socket_wait_ready(sock, POLLOUT, &wait);
                if (wait_err < 0) {
                    if (sent > 0) {
                        res = (ssize_t) sent;
                        break;
                    }
                    res = wait_err;
                    errno = 0;
                    break;
                }
                continue;
            }
            // Linux reports the bytes that did get through and leaves the
            // error to be rediscovered by the next call.
            if (sent > 0)
                res = (ssize_t) sent;
            break;
        }
    }
    free(buffer);
    if (res < 0) {
        if (res > -4096 && res < 0 && errno == 0)
            return res;
        if (socket_should_map_unix_eperm_to_eagain(sock, real_flags)) {
            sock_trace("sendto", sock, -1, _EAGAIN);
            sock_debug_event("sendto", sock, -1, _EAGAIN);
            sock_x11_event("sendto-eagain", sock, -1, _EAGAIN, len);
            return _EAGAIN;
        }
        // MSG_NOSIGNAL: EPIPE without the guest's SIGPIPE, which is for streams alone.
        int mapped_err = unix_host_missing_is_refused(sock,
                errno_map_flags((flags & MSG_NOSIGNAL_) || sock->socket.type != SOCK_STREAM_));
        sock_translate_err(sock, &mapped_err);
        mapped_err = inet_send_unconnected_err(sock, mapped_err, flags & MSG_NOSIGNAL_);
        if (sockaddr_addr == 0)
            mapped_err = unix_send_unconnected_err(sock, mapped_err);
        // A /dev/log or initctl path whose socket exists but has no live reader
        // (e.g. a stale socket left by a dead daemon) falls back to discarding.
        if (sendto_devlog_fallback &&
                (mapped_err == _ECONNREFUSED || mapped_err == _ENOTCONN || mapped_err == _ENOENT))
            return len;
        sock_trace("sendto", sock, -1, mapped_err);
        sock_debug_event("sendto", sock, -1, mapped_err);
        if (mapped_err == _EAGAIN)
            sock_x11_event("sendto-eagain", sock, -1, mapped_err, len);
        else
            sock_x11_event("sendto-err", sock, -1, mapped_err, len);
        return mapped_err;
    }
    // The in-band cred header is emulator plumbing, not payload.
    if (unix_dgram && res >= (ssize_t) sizeof(dgram_hdr))
        res -= sizeof(dgram_hdr);
    sock_trace("sendto", sock, res, 0);
    sock_debug_event("sendto", sock, res, 0);
    if ((size_t) res != len)
        sock_x11_event("sendto-short", sock, res, 0, len);
    return res;

error:
    free(buffer);
    return err;
}

int_t sys_sendto(fd_t sock_fd, addr_t buffer_addr, dword_t len, dword_t flags, addr_t sockaddr_addr, dword_t sockaddr_len) {
    return fasync_wrote(sock_fd, sys_sendto_common(sock_fd, buffer_addr, len, flags, sockaddr_addr, sockaddr_len), len);
}

int_t sys_sendto_guest(fd_t sock_fd, guest_addr_t buffer_addr, dword_t len, dword_t flags, guest_addr_t sockaddr_addr, dword_t sockaddr_len) {
    return fasync_wrote(sock_fd, sys_sendto_common(sock_fd, buffer_addr, len, flags, sockaddr_addr, sockaddr_len), len);
}

// MSG_ERRQUEUE: what was sent, and where to. (What became of it is for recvmsg to say.)
static int_t recvfrom_error(struct fd *sock, guest_addr_t buffer_addr, dword_t len, dword_t flags,
        guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    uint_t guest_len = 0, name_len = sizeof(struct sockaddr_storage);
    if (sockaddr_addr != 0 && user_get(sockaddr_len_addr, guest_len))
        return _EFAULT;
    struct sock_error *one = sock_errq_take(sock);
    if (one == NULL)
        return _EAGAIN;
    struct sockaddr_storage name;
    struct msghdr msg = {.msg_name = &name, .msg_namelen = name_len};
    (void) sock_error_read(sock, one, &msg);
    name_len = msg.msg_namelen;
    const size_t part = one->said.len < len ? one->said.len : len;
    int_t res = (int_t) (flags & MSG_TRUNC_ ? one->said.len : part);
    if (part != 0 && user_write(buffer_addr, one->data, part))
        res = _EFAULT;
    free(one);
    if (res < 0 || sockaddr_addr == 0)
        return res;
    const int err = sockaddr_write(sockaddr_addr, &name, guest_len, &name_len);
    return err < 0 ? err : user_put(sockaddr_len_addr, name_len) ? _EFAULT : res;
}

static int_t sys_recvfrom_common(fd_t sock_fd, guest_addr_t buffer_addr, dword_t len, dword_t flags,
        guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    STRACE("recvfrom(%d, 0x%llx, %d, %d, 0x%llx, 0x%llx)", sock_fd,
            (unsigned long long) buffer_addr, len, flags,
            (unsigned long long) sockaddr_addr,
            (unsigned long long) sockaddr_len_addr);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == AF_LOCAL_) {
        int peer_err = unix_socket_finish_peer(sock);
        if (peer_err < 0)
            return peer_err;
    }
    if ((flags & MSG_ERRQUEUE_) && sock_errqueue_is_inet(sock))
        return recvfrom_error(sock, buffer_addr, len, flags, sockaddr_addr, sockaddr_len_addr);
    int real_flags = sock_flags_to_real(flags);
    if (real_flags < 0)
        return _EINVAL;
    // MSG_TRUNC on a message-based (datagram/seqpacket/raw) socket must return
    // the REAL datagram length, even though only `len` bytes are copied. Darwin
    // ignores MSG_TRUNC as a recv input flag, so we measure the true length by
    // receiving into a buffer large enough to hold the whole datagram and then
    // copy back only what the caller asked for. (Netlink has its own MSG_TRUNC
    // path.)
    // A SEQPACKET frame says its length itself.
    bool unix_seqpacket = sock_is_unix_seqpacket(sock);
    struct unix_seqpacket_hdr seq_hdr = {};
    bool dgram_trunc = (flags & MSG_TRUNC_) && !unix_seqpacket &&
        sock->socket.type != SOCK_STREAM_ && sock->socket.domain != AF_NETLINK_;
    // (At most SOCK_MAX_IO in one call, as sys_sendto_common says.)
    if (len > SOCK_MAX_IO)
        len = SOCK_MAX_IO;
    // MSG_TRUNC on TCP is for throwing data away: nothing is copied, and there
    // need not be a buffer (tcp(7)).
    bool discard = (flags & MSG_TRUNC_) && sock->socket.type == SOCK_STREAM_ &&
        (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_);
    // What a stream has that does not fit the caller's memory stays in it, so it
    // is not asked for more than can be copied (kernel/fs/io.inc, read_room).
    // Asked for nothing it still waits for something, or says EAGAIN, and leaves
    // it: one byte is looked at, where Darwin would answer 0 at once.
    const bool of_nothing = sock->socket.type == SOCK_STREAM_ && len == 0;
    if (of_nothing) {
        len = 1;
        real_flags = (real_flags | MSG_PEEK) & ~MSG_WAITALL;
    } else if (sock->socket.type == SOCK_STREAM_ && !discard) {
        len = (dword_t) user_reach(buffer_addr, len, true);
        // With no memory at all it is EFAULT, once there is something to copy:
        // the call waits for that first, or says EAGAIN, or 0 at the end. So
        // one byte is looked at, and the copy of it fails below.
        if (len == 0) {
            len = 1;
            real_flags = (real_flags | MSG_PEEK) & ~MSG_WAITALL;
        }
    }
    size_t recv_cap = len;
    if (dgram_trunc && recv_cap < 65536)
        recv_cap = 65536;
    // (Nor does Darwin look for a datagram when there is no room for any of it.)
    if (recv_cap == 0 && sock->socket.type != SOCK_STREAM_ && !unix_seqpacket)
        recv_cap = 1;
    // AF_LOCAL datagrams arrive with an in-band cred header (see struct
    // unix_dgram_cred_hdr); receive into extra headroom and strip it below.
    bool unix_dgram = sock_is_unix_dgram(sock);
    if (unix_dgram)
        recv_cap += sizeof(struct unix_dgram_cred_hdr);
    uint_t sockaddr_len = 0;
    if (sockaddr_len_addr != 0)
        if (user_get(sockaddr_len_addr, sockaddr_len))
            return _EFAULT;
    // Asked for with a negative length: EINVAL, as accept4 above.
    if (sockaddr_addr != 0 && (int_t) sockaddr_len < 0)
        return _EINVAL;
    if (sock_is_initctl_sink(sock)) {
        uint_t zero = 0;
        if (sockaddr_len_addr != 0)
            if (user_put(sockaddr_len_addr, zero))
                return _EFAULT;
        return 0;
    }

    char *buffer = malloc(recv_cap != 0 ? recv_cap : 1);
    if (buffer == NULL)
        return _ENOMEM;
    // What the guest's buffer holds, which is all that is written back. A
    // socket of a private network namespace is told the sender by the HOST
    // as a path (see "Loopback in a private network namespace"), which
    // needs more room than the sockaddr_in the guest made space for. The
    // room is the host's largest address and never the guest's length, which
    // is the guest's to choose (see sys_accept4_common).
    uint_t guest_sockaddr_len = sockaddr_len;
    char sockaddr[sizeof(struct sockaddr_storage)];
    if (sockaddr_len > sizeof(sockaddr) || (sockaddr_addr != 0 && sock->socket.domain != AF_NETLINK_))
        sockaddr_len = sizeof(sockaddr);
    if (sock->socket.domain == PF_PACKET_) {
        struct iovec iov = {.iov_base = buffer, .iov_len = len};
        struct msghdr msg = {.msg_name = sockaddr, .msg_namelen = sizeof(sockaddr), .msg_iov = &iov, .msg_iovlen = 1};
        ssize_t got = 0;
        TASK_MAY_BLOCK {
            got = packet_recvmsg(sock, &msg, flags, NULL);
        }
        const size_t here = got < 0 ? 0 : (size_t) got < len ? (size_t) got : len;
        const bool fault = here != 0 && user_write(buffer_addr, buffer, here);
        free(buffer);
        if (got < 0 || fault)
            return fault ? _EFAULT : (int_t) got;
        sockaddr_len = msg.msg_namelen;
        const int err = sockaddr_addr == 0 ? 0 : packet_addr_write(sockaddr_addr, sockaddr, guest_sockaddr_len, sockaddr_len);
        if (err < 0)
            return err;
        return sockaddr_len_addr != 0 && user_put(sockaddr_len_addr, sockaddr_len) ? _EFAULT : (int_t) got;
    }
    if (sock->socket.domain == AF_NETLINK_) {
        struct iovec iov = {
            .iov_base = buffer,
            .iov_len = len,
        };
        struct msghdr msg = {
            .msg_name = sockaddr_addr != 0 ? (void *) sockaddr : NULL,
            .msg_namelen = sockaddr_len,
            .msg_iov = &iov,
            .msg_iovlen = 1,
        };
        // io_block, as every other socket wait sets it: /proc reports the
        // task sleeping rather than running, and the address-space barrier
        // leaves it unpoked (task_poke_shared_mem).
        ssize_t netlink_res = 0;
        TASK_MAY_BLOCK {
            netlink_res = netlink_handle_recvmsg(sock, &msg, flags);
        }
        if (netlink_res < 0) {
            free(buffer);
            return (int_t) netlink_res;
        }
        if (netlink_res > 0 && user_write(buffer_addr, buffer, netlink_res)) {
            free(buffer);
            return _EFAULT;
        }
        free(buffer);
        if (sockaddr_addr != 0) {
            int err = netlink_sockaddr_write(sockaddr_addr, sockaddr, &msg.msg_namelen);
            if (err < 0)
                return err;
            sockaddr_len = msg.msg_namelen;
        }
        if (sockaddr_len_addr != 0)
            if (user_put(sockaddr_len_addr, sockaddr_len))
                return _EFAULT;
        return (int_t) netlink_res;
    }
    int ready = net_stack_ready(sock, !socket_call_is_blocking(sock, real_flags));
    if (ready < 0) {
        free(buffer);
        return ready;
    }
    ssize_t res = 0;
    // MSG_WAITALL must not be handed to a nonblocking host socket: Darwin
    // returns EAGAIN rather than a short read when it cannot fill the buffer
    // (measured), so passing it through would spin forever on a stream that
    // never delivers the whole request. Accumulate here instead. Streams in
    // blocking mode only, which is everywhere Linux honors the flag at all.
    bool waitall = (real_flags & MSG_WAITALL) &&
        socket_call_is_blocking(sock, real_flags) && socket_is_stream(sock);
    bool waitall_peek = waitall && (real_flags & MSG_PEEK);
    int host_flags = waitall ? (real_flags & ~MSG_WAITALL) : real_flags;
    size_t got = 0;
    struct socket_io_wait wait = {};
    bool peer_gone_dropped = false;
    socket_force_host_nonblock(sock);
    const size_t peek_skip = sock_peek_offset(sock, host_flags);
    TASK_MAY_BLOCK {
        while (1) {
            sigset_t oldmask;
            // Not for a SEQPACKET socket: its read takes a lock, and a poke
            // that unwound it from in there would leave the lock held for
            // good -- every other reader of the socket then hangs on it, and
            // so does the thread's own exit, which waits for its locks. The
            // read never blocks, so it needs no unwinding out of.
            //
            // Nor for a non-blocking call: Linux never fails one with EINTR --
            // a pending signal is delivered when it returns -- and programs
            // take EINTR there for a dead peer (Xwayland dropped its window
            // manager this way, and labwc crashed). The host socket is
            // non-blocking, so the call cannot sleep for a poke to end.
            // (Asked each time round: a rule may come while this waits.)
            const bool host_ping = sock_hears_some(sock);
            bool host_call_guarded = !unix_seqpacket && !host_ping && socket_call_is_blocking(sock, real_flags);
            if (host_call_guarded && !socket_blocking_syscall_begin(&oldmask)) {
                // A failed begin may be nothing but an unwound host SIGUSR1
                // poke, with no guest signal behind it -- the case fs/real.c's
                // two sigunwind branches retry and socket_wait_ready ignores.
                // These two loops alone handed it to the guest as EINTR, and a
                // checkpoint leaves just such a poke pending: the freezer's
                // wakes land while the thread has SIGUSR1 blocked, and the call
                // re-executed after the thaw unblocks it here. Measured:
                // recvfrom and recvmsg on a UDP socket with SO_RCVTIMEO failed
                // with EINTR at the thaw, on arm64 and amd64, with no signal
                // pending and the freeze already over.
                if (!socket_guest_signal_pending())
                    continue;
                res = errno_map();
                errno = 0;
                break;
            }
            if (host_ping)
                sock_hearing(sock, true);
            errno = 0;
            if (unix_seqpacket) {
                struct iovec room = {.iov_base = buffer, .iov_len = recv_cap};
                struct msghdr one = {.msg_iov = &room, .msg_iovlen = 1};
                res = unix_seqpacket_recvmsg(sock, &one, host_flags, &seq_hdr);
            } else if (host_flags & MSG_OOB) {
                struct iovec room = {.iov_base = buffer, .iov_len = recv_cap};
                struct msghdr one = {.msg_iov = &room, .msg_iovlen = 1};
                res = sock_host_recvmsg(sock, &one, host_flags);
                sockaddr_len = 0; // a stream names nobody
            } else if (peek_skip != 0) {
                struct iovec room = {.iov_base = buffer, .iov_len = recv_cap};
                struct msghdr one = {.msg_iov = &room, .msg_iovlen = 1};
                res = sock_peek_past(sock, &one, peek_skip, host_flags, &wait.queue_full);
                sockaddr_len = 0;
            } else if (host_ping && (res = sock_ping_heard(sock)) <= 0) {
                if (res == 0)
                    errno = EAGAIN;
                res = -1;
            } else if (sockaddr_addr == 0 && sockaddr_len_addr == 0) {
                res = recv(sock->real_fd, buffer + got, recv_cap - got, host_flags);
            } else {
                res = recvfrom(sock->real_fd, buffer + got, recv_cap - got, host_flags,
                               sockaddr_addr != 0 ? (void *) sockaddr : NULL,
                               sockaddr_len_addr != 0 ? &sockaddr_len : NULL);
            }
            if (host_ping) {
                res = dgram_filter_cut(sock, res);
                sock_hearing(sock, false);
            }
            if (host_call_guarded)
                socket_blocking_syscall_end();
            if (res >= 0) {
                if (!waitall)
                    break;
                if (waitall_peek) {
                    // A peek always reads from the front of the stream, so
                    // there is nothing to accumulate: re-peek the whole
                    // request until it is all there (or the peer hangs up).
                    if (res == 0 || (size_t) res >= len)
                        break;
                } else {
                    got += (size_t) res;
                    if (res == 0 || got >= len) {
                        res = (ssize_t) got;
                        break;
                    }
                }
                int wait_err = socket_wait_ready(sock, POLLIN, &wait);
                if (wait_err < 0) {
                    // Interrupted or timed out part way: hand back what
                    // arrived. Only an empty result may report the error.
                    if (!waitall_peek)
                        res = (ssize_t) got;
                    break;
                }
                continue;
            }
            if (sock_io_drop_peer_gone(sock, &peer_gone_dropped))
                continue;
            if (socket_should_retry_io_eintr(sock, real_flags))
                continue;
            if (unix_dgram_read_over(sock, real_flags)) {
                res = 0;
                break;
            }
            if (socket_should_retry_io_eagain(sock, real_flags)) {
                int wait_err = socket_wait_ready(sock, POLLIN, &wait);
                if (wait_err < 0) {
                    if (got > 0) {
                        res = (ssize_t) got;
                        break;
                    }
                    res = wait_err;
                    errno = 0;
                    break;
                }
                continue;
            }
            if (got > 0)
                res = (ssize_t) got;
            break;
        }
    }
    if (res <= 0) {
        // A pending socket error outranks both EOF and EAGAIN, and AOK's own
        // poll probe may already have taken it off the host. See
        // sock_take_pending_error.
        int pending = sock_take_pending_error(sock);
        if (pending != 0) {
            free(buffer);
            sock_trace("recvfrom", sock, -1, pending);
            sock_debug_event("recvfrom", sock, -1, pending);
            return pending;
        }
    }
    if (res < 0) {
        free(buffer);
        if (res > -4096 && res < 0 && errno == 0)
            return res;
        if (socket_should_map_unix_eperm_to_eagain(sock, real_flags)) {
            sock_trace("recvfrom", sock, -1, _EAGAIN);
            sock_debug_event("recvfrom", sock, -1, _EAGAIN);
            sock_x11_event("recvfrom-eagain", sock, -1, _EAGAIN, len);
            return _EAGAIN;
        }
        int mapped_err = errno_map();
        bool was_dead = sock->socket.conn_dead;
        sock_translate_err(sock, &mapped_err);
        mapped_err = unix_recv_unconnected_err(sock, mapped_err);
        // Already reported. A connection that is gone reads end-of-file from
        // here on, exactly as a reset one does on Linux and on the host.
        if (was_dead && mapped_err == _ECONNRESET) {
            sock_trace("recvfrom", sock, 0, 0);
            return 0;
        }
        sock_trace("recvfrom", sock, -1, mapped_err);
        sock_debug_event("recvfrom", sock, -1, mapped_err);
        if (mapped_err == _EAGAIN)
            sock_x11_event("recvfrom-eagain", sock, -1, mapped_err, len);
        else
            sock_x11_event("recvfrom-err", sock, -1, mapped_err, len);
        return mapped_err;
    }
    if (sock->urgent_held && res > 0 && !(real_flags & (MSG_OOB | MSG_PEEK)))
        sock_urgent_passed(sock, (size_t) res);

    if (unix_seqpacket && res >= 0 && seq_hdr.magic == UNIX_SEQPACKET_MAGIC) {
        // MSG_TRUNC asks for the message's own length, which may be more
        // than was copied. And a message taken without a msghdr takes its
        // descriptors nowhere: they are closed, as on Linux.
        if (flags & MSG_TRUNC_)
            res = (ssize_t) seq_hdr.len;
        if (seq_hdr.scm_cookie != 0 && !(real_flags & MSG_PEEK)) {
            struct scm *dropped = unix_dgram_scm_take(seq_hdr.scm_cookie);
            if (dropped != NULL)
                scm_free(dropped);
        }
    }
    // Strip the in-band cred header off AF_LOCAL datagrams (this bare
    // recvfrom/recv surface has nowhere to deliver creds; recvmsg does).
    struct unix_dgram_cred_hdr stripped_hdr = {};
    if (unix_dgram && res >= (ssize_t) sizeof(stripped_hdr)) {
        memcpy(&stripped_hdr, buffer, sizeof(stripped_hdr));
        if (stripped_hdr.magic == UNIX_DGRAM_CRED_MAGIC) {
            res -= sizeof(stripped_hdr);
            memmove(buffer, buffer + sizeof(stripped_hdr), res);
            // A datagram consumed without a msghdr discards its SCM_RIGHTS
            // parcel (Linux closes the fds in that case); reclaim it so the
            // fds don't linger until the registry TTL.
            if (stripped_hdr.scm_cookie != 0) {
                struct scm *dropped = unix_dgram_scm_take(stripped_hdr.scm_cookie);
                if (dropped != NULL)
                    scm_free(dropped);
            }
        }
    }
    // With MSG_TRUNC on a datagram the real length (res) can exceed the user
    // buffer; copy only what fits but report the true length below.
    if (of_nothing || (len == 0 && !dgram_trunc && !unix_seqpacket))
        res = 0;
    sock_peek_moved(sock, (real_flags & MSG_PEEK) != 0, (size_t) res);
    if (res > 0 && sock_is_icmp(sock) && !sock->socket.net_emul) {
        struct iovec iov = {.iov_base = buffer, .iov_len = recv_cap};
        struct msghdr one = {.msg_name = sockaddr_addr != 0 ? sockaddr : NULL, .msg_iov = &iov, .msg_iovlen = 1};
        net_main_icmp_from(sock, &one, (size_t) res, (real_flags & MSG_PEEK) != 0);
    }
    size_t copy_len = (size_t) res < len ? (size_t) res : len;
    if (copy_len > 0 && !discard && user_write(buffer_addr, buffer, copy_len)) {
        free(buffer);
        return _EFAULT;
    }
    free(buffer);
    bool icmp_have = false, icmp_v6 = false;
    uint8_t icmp_from[16];
    if (sock->socket.net_emul_icmp && res > 0)
        icmp_have = net_emul_icmp_from_take(sock, (real_flags & MSG_PEEK) != 0, &icmp_v6, icmp_from);
    if (sockaddr_addr != 0) {
        if (sock->socket.net_emul_icmp)
            net_emul_icmp_from_report(sock, icmp_have, icmp_v6, icmp_from, &sockaddr, &sockaddr_len);
        else if (sock->socket.net_emul)
            net_emul_from_host(sock, &sockaddr, &sockaddr_len);
        else if (sock->socket.domain == AF_INET_)
            inet_nat_rewrite_src(sock, &sockaddr);
        net_main_from(sock, &sockaddr);
        int err;
        if (sock->socket.domain == AF_LOCAL_)
            err = unix_sender_write(sock, unix_dgram ? &stripped_hdr : NULL,
                    unix_dgram ? stripped_hdr.magic == UNIX_DGRAM_CRED_MAGIC :
                    unix_seqpacket ? seq_hdr.magic == UNIX_SEQPACKET_MAGIC : res > 0 && !(real_flags & MSG_OOB),
                    sockaddr_addr, guest_sockaddr_len, &sockaddr_len);
        else
            err = sockaddr_write(sockaddr_addr, sockaddr, guest_sockaddr_len, &sockaddr_len);
        if (err < 0)
            return err;
    }
    if (sockaddr_len_addr != 0)
        if (user_put(sockaddr_len_addr, sockaddr_len))
            return _EFAULT;
    sock_trace("recvfrom", sock, res, 0);
    sock_debug_event("recvfrom", sock, res, 0);
    if (res == 0)
        sock_x11_event("recvfrom-eof", sock, 0, 0, len);
    return res;
}

int_t sys_recvfrom(fd_t sock_fd, addr_t buffer_addr, dword_t len, dword_t flags, addr_t sockaddr_addr, addr_t sockaddr_len_addr) {
    return sys_recvfrom_common(sock_fd, buffer_addr, len, flags, sockaddr_addr, sockaddr_len_addr);
}

int_t sys_recvfrom_guest(fd_t sock_fd, guest_addr_t buffer_addr, dword_t len, dword_t flags, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr) {
    return sys_recvfrom_common(sock_fd, buffer_addr, len, flags, sockaddr_addr, sockaddr_len_addr);
}

int_t sys_send(fd_t sock_fd, addr_t buf, dword_t len, int_t flags) {
    return sys_sendto(sock_fd, buf, len, flags, 0, 0);
}

int_t sys_recv(fd_t sock_fd, addr_t buf, dword_t len, int_t flags) {
    return sys_recvfrom(sock_fd, buf, len, flags, 0, 0);
}

// A local connection's two ends, as their bits say. An end that reads no more is one
// whose other end writes no more: what it was sent is still there, and then the end,
// and a writer hears EPIPE. Asked to shut the reading side itself, Darwin throws away
// what was there, and goes on taking what the other end writes.
void unix_conn_shut_locked(struct fd *sock) {
    struct fd *peer = sock->socket.unix_peer;
    const uint8_t own = atomic_load(&sock->socket.shut);
    if (own & 2)
        (void) shutdown(sock->real_fd, SHUT_WR);
    if (peer == NULL || peer->real_fd < 0)
        return;
    const uint8_t theirs = atomic_load(&peer->socket.shut);
    if (own & 1)
        (void) shutdown(peer->real_fd, SHUT_WR);
    atomic_fetch_or(&peer->socket.shut, (uint8_t) ((own & 1) << 1 | own >> 1));
    atomic_fetch_or(&sock->socket.shut, (uint8_t) ((theirs & 1) << 1 | theirs >> 1));
}

static int unix_shutdown(struct fd *sock, uint8_t bits) {
    if (sock_is_unix_dgram(sock)) {
        // The host is not told: it has the same habits here, and refuses the other
        // end's writes with EINVAL.
        unix_dgram_shut(sock, bits);
        socket_wait_wake(sock);
        poll_wakeup_for_host(sock, (bits & 1 ? POLL_READ | POLL_RDHUP : 0) |
                (atomic_load(&sock->socket.shut) == 3 ? POLL_HUP : 0));
        return 0;
    }
    lock(&peer_lock, 0);
    atomic_fetch_or(&sock->socket.shut, bits);
    const bool paired = sock->socket.unix_peer != NULL;
    if (paired)
        unix_conn_shut_locked(sock);
    unlock(&peer_lock);
    // Not accepted yet, or the other end has gone: nothing of its is lost, or can be.
    // And it always succeeds: a second time, with the other end gone, or before there
    // was one. runc does it to a pair the container's first process may be done with.
    if (!paired)
        (void) shutdown(sock->real_fd, bits - 1);
    return 0;
}

int_t sys_shutdown(fd_t sock_fd, dword_t how) {
    STRACE("shutdown(%d, %d)", sock_fd, how);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    if (sock->socket.domain == PF_PACKET_)
        return _EOPNOTSUPP;
    if (how > SHUT_RDWR)
        return _EINVAL;
    const bool tcp = sock->socket.type == SOCK_STREAM_ &&
        (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_);
    const uint8_t bits = (uint8_t) (how + 1);
    if (sock->socket.net_emul_pair != 0) {
        if (net_emul_pair_over(sock))
            return _ENOTCONN;
        // Said before the host is asked, which wakes the other end.
        atomic_fetch_or(&sock->socket.shut, bits);
        (void) shutdown(sock->real_fd, (int) how);
        return 0;
    }
    if (sock->socket.domain == AF_LOCAL_ && sock->real_fd >= 0 && !sock->socket.listening)
        return unix_shutdown(sock, bits);
    int err = shutdown(sock->real_fd, how);
    if (err == 0 && tcp)
        atomic_fetch_or(&sock->socket.shut, bits);
    if (err < 0) {
        // Again, on TCP, is nothing new, for as long as the other end has not
        // finished as well.
        if (errno == ENOTCONN && tcp && (atomic_load(&sock->socket.shut) & bits) == bits) {
            struct pollfd read_side = {.fd = sock->real_fd, .events = POLLIN};
            if (!(host_poll_now(&read_side) && (read_side.revents & POLLHUP)))
                return 0;
            errno = ENOTCONN;
        }
        // Linux shuts a LISTENING socket down cleanly -- inet_shutdown's
        // TCP_LISTEN arm disconnects and returns 0 -- and reserves ENOTCONN
        // for a socket that never had a peer (TCP_CLOSE). Darwin makes no such
        // distinction and refuses both, so the ordinary "stop accepting, wake
        // everyone polling this listener" idiom failed here.
        // Asked of the fd, not of the host: Darwin has no SO_ACCEPTCONN at all
        // (getsockopt on it returns ENOPROTOOPT), which is why sys_listen
        // records this in the first place.
        if (errno == ENOTCONN && sock->socket.listening)
            return 0;
        return errno_map();
    }
    return 0;
}
