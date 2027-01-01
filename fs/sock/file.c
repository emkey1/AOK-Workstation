#if defined(__APPLE__)
#include <sys/event.h>
#endif
#include "fs/net_packet.h"
#include "fs/sock/sock_internal.h"
#include "fs/net_fwd.h"
#include "fs/net_stack.h"

lock_t peer_lock = LOCK_INITIALIZER;

static ssize_t sock_ioctl_size(int cmd);

static int sock_ifreq_name_from_index(struct ifreq_ *ifreq) {
    unsigned ifindex = (unsigned) ifreq->ifr_ifru.ifindex;
    if (ifindex == 0)
        return _ENODEV;
    char name[NET_VIF_NAME_MAX];
    if (!net_vif_main_name(ifindex, name))
        return _ENODEV;
    memset(ifreq->name, 0, sizeof(ifreq->name));
    strncpy(ifreq->name, name, sizeof(ifreq->name) - 1);
    return 0;
}

static int sock_ifreq_index_from_name(struct ifreq_ *ifreq) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    unsigned ifindex = host_ifindex_by_name(ifreq->name);
    if (ifindex == 0)
        return _ENODEV;
    ifreq->ifr_ifru.ifindex = (int32_t) ifindex;
    return 0;
}

static int sock_ifreq_flags_from_name(struct ifreq_ *ifreq) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;
    int err = _ENODEV;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        if (strncmp(cursor->ifa_name, ifreq->name, sizeof(ifreq->name)) != 0)
            continue;
        ifreq->ifr_ifru.flags = (int16_t) netlink_linux_if_flags(cursor->ifa_flags);
        err = 0;
        break;
    }
    freeifaddrs(addrs);
    return err;
}

static int sock_ifreq_txqlen_from_name(struct ifreq_ *ifreq) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    if (host_ifindex_by_name(ifreq->name) == 0)
        return _ENODEV;
    // iSH does not model per-interface queueing. BusyBox's `ip addr` always
    // probes SIOCGIFTXQLEN rather than reading the IFLA_TXQLEN we already put
    // in the RTM_NEWLINK dump, so without this it spams "ioctl 0x8942 failed:
    // Not a tty" (ENOTTY from the realfs passthrough). Report the conventional
    // Linux default, matching netlink_fill_link_info()'s txqlen.
    ifreq->ifr_ifru.qlen = 1000;
    return 0;
}

static int sock_ifreq_mtu_from_name(struct ifreq_ *ifreq) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;
    int err = _ENODEV;
    int32_t mtu = 1500;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        if (strncmp(cursor->ifa_name, ifreq->name, sizeof(ifreq->name)) != 0)
            continue;
        err = 0;
#if defined(__APPLE__)
        if (cursor->ifa_data != NULL) {
            const struct if_data *stats = (const struct if_data *) cursor->ifa_data;
            if (stats->ifi_mtu != 0)
                mtu = (int32_t) stats->ifi_mtu;
        }
#endif
        break;
    }
    freeifaddrs(addrs);
    if (err < 0)
        return err;
    ifreq->ifr_ifru.mtu = mtu;
    return 0;
}

static int sock_ifreq_metric_from_name(struct ifreq_ *ifreq) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    if (host_ifindex_by_name(ifreq->name) == 0)
        return _ENODEV;
    // iSH does not model per-route metrics; 0 is the Linux default net-tools/
    // busybox ifconfig display when a device has none configured.
    ifreq->ifr_ifru.metric = 0;
    return 0;
}

static int sock_ifreq_hwaddr_from_name(struct ifreq_ *ifreq) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;
    int err = _ENODEV;
    bool is_loopback = false;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        if (strncmp(cursor->ifa_name, ifreq->name, sizeof(ifreq->name)) != 0)
            continue;
        err = 0;
        if (cursor->ifa_flags & IFF_LOOPBACK)
            is_loopback = true;
    }
    if (err < 0) {
        freeifaddrs(addrs);
        return err;
    }

    memset(&ifreq->ifr_ifru.addr, 0, sizeof(ifreq->ifr_ifru.addr));
    ifreq->ifr_ifru.addr.family = is_loopback ? ARPHRD_LOOPBACK_ : ARPHRD_ETHER_;
#if defined(__APPLE__)
    // A loopback interface has no link-layer address; only look for one on
    // AF_LINK entries here, mirroring netlink_fill_link_info()'s IFLA_ADDRESS.
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL || cursor->ifa_addr == NULL)
            continue;
        if (strcmp(cursor->ifa_name, ifreq->name) != 0)
            continue;
        if (cursor->ifa_addr->sa_family != AF_LINK)
            continue;
        const struct sockaddr_dl *sdl = (const struct sockaddr_dl *) cursor->ifa_addr;
        if (sdl->sdl_alen == 0 || sdl->sdl_alen > sizeof(ifreq->ifr_ifru.addr.data))
            continue;
        memcpy(ifreq->ifr_ifru.addr.data, LLADDR(sdl), sdl->sdl_alen);
        break;
    }
#endif
    freeifaddrs(addrs);
    return 0;
}

enum sock_ifreq_addr_field_ {
    SOCK_IFREQ_ADDR_,
    SOCK_IFREQ_DSTADDR_,
    SOCK_IFREQ_BRDADDR_,
    SOCK_IFREQ_NETMASK_,
};

// SIOCGIFADDR/DSTADDR/BRDADDR/NETMASK all read a struct sockaddr_in out of the
// same ifr_ifru.addr slot; only which host-side address they report differs.
// A device that exists but has no IPv4 configured (in_dev is NULL on real
// Linux) fails with EADDRNOTAVAIL rather than ENODEV; a device with IPv4 but
// not point-to-point/broadcast reports 0.0.0.0 for dst/brd, matching Linux.
static int sock_ifreq_addr_field_from_name(struct ifreq_ *ifreq, enum sock_ifreq_addr_field_ field) {
    if (ifreq->name[0] == '\0')
        return _ENODEV;
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;
    bool device_found = false;
    bool inet_found = false;
    uint32_t result = 0;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        if (strncmp(cursor->ifa_name, ifreq->name, sizeof(ifreq->name)) != 0)
            continue;
        device_found = true;
        if (cursor->ifa_addr == NULL || cursor->ifa_addr->sa_family != AF_INET)
            continue;
        inet_found = true;
        const struct sockaddr *want = NULL;
        switch (field) {
            case SOCK_IFREQ_ADDR_:
                want = cursor->ifa_addr;
                break;
            case SOCK_IFREQ_DSTADDR_:
                if ((cursor->ifa_flags & IFF_POINTOPOINT) && cursor->ifa_dstaddr != NULL)
                    want = cursor->ifa_dstaddr;
                break;
            case SOCK_IFREQ_BRDADDR_:
                if ((cursor->ifa_flags & IFF_BROADCAST) && cursor->ifa_broadaddr != NULL)
                    want = cursor->ifa_broadaddr;
                break;
            case SOCK_IFREQ_NETMASK_:
                want = cursor->ifa_netmask;
                break;
        }
        if (want != NULL && want->sa_family == AF_INET)
            result = ((const struct sockaddr_in *) want)->sin_addr.s_addr;
        break;
    }
    freeifaddrs(addrs);
    if (!device_found)
        return _ENODEV;
    if (!inet_found)
        return _EADDRNOTAVAIL;

    struct sockaddr_in_ *sin = (struct sockaddr_in_ *) &ifreq->ifr_ifru.addr;
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET_;
    sin->sin_addr = result;
    return 0;
}

static int sock_ifconf(void *arg) {
    bool is_64bit = task_is_64bit(current);
    struct guest_ifconf32_ *ifconf32 = arg;
    struct guest_ifconf64_ *ifconf64 = arg;
    int32_t guest_len = is_64bit ? ifconf64->guest_len : ifconf32->guest_len;
    guest_addr_t guest_buf = is_64bit ? ifconf64->guest_buf : ifconf32->guest_buf;

    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;

    // As Linux dev_ifconf(): a NULL ifc_buf is a size query and ifc_len is
    // ignored, and with a buffer a negative ifc_len just fits nothing. OpenJDK
    // makes the size query without setting ifc_len, so refusing a negative
    // one made NetworkInterface.getNetworkInterfaces() throw (Gradle's "Could
    // not determine a usable wildcard IP", #572).
    size_t capacity = guest_len > 0 ? (size_t) guest_len : 0;
    size_t used = 0;
    size_t total = 0;
    size_t entry_size = is_64bit ? sizeof(struct guest_ifreq_addr64_) : sizeof(struct guest_ifreq_addr32_);
    int err = 0;

    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL || cursor->ifa_addr == NULL)
            continue;
        if (cursor->ifa_addr->sa_family != AF_INET)
            continue;

        struct guest_ifreq_addr64_ entry = {};
        strncpy(entry.name, cursor->ifa_name, sizeof(entry.name) - 1);
        entry.guest_addr.sin_family = AF_INET_;
        entry.guest_addr.sin_port = 0;
        entry.guest_addr.sin_addr = ((const struct sockaddr_in *) cursor->ifa_addr)->sin_addr.s_addr;

        total += entry_size;
        if (guest_buf == 0 || used + entry_size > capacity)
            continue;
        if (user_write(guest_buf + used, &entry, entry_size)) {
            err = _EFAULT;
            break;
        }
        used += entry_size;
    }
    // And the links beside the host's.
    struct net_vif_info vifs[NET_NS_MAX_VIFS];
    int n_vifs = net_vif_list(NULL, vifs, NET_NS_MAX_VIFS);
    for (int i = 0; i < n_vifs && i < NET_NS_MAX_VIFS; i++) {
        for (int j = 0; j < vifs[i].n_addrs && err == 0; j++) {
            if (vifs[i].addrs[j].v6 || !vifs[i].up)
                continue;
            struct guest_ifreq_addr64_ entry = {};
            strcpy(entry.name, vifs[i].name);
            entry.guest_addr.sin_family = AF_INET_;
            memcpy(&entry.guest_addr.sin_addr, vifs[i].addrs[j].addr, 4);
            total += entry_size;
            if (guest_buf == 0 || used + entry_size > capacity)
                continue;
            if (user_write(guest_buf + used, &entry, entry_size))
                err = _EFAULT;
            else
                used += entry_size;
        }
    }

    freeifaddrs(addrs);
    if (err < 0)
        return err;

    int32_t result_len = guest_buf == 0 ? (int32_t) total : (int32_t) used;
    if (is_64bit)
        ifconf64->guest_len = result_len;
    else
        ifconf32->guest_len = result_len;
    return 0;
}

void sock_translate_err(struct fd *fd, int *err) {
    if (*err == _ECONNREFUSED)
        sock_errq_owes(fd);
    // on ios, when the device goes to sleep, all connected sockets are killed.
    // reads/writes return ENOTCONN, which I'm pretty sure is a violation of
    // posix. so instead, detect this and return ECONNRESET.
    if (*err == _ENOTCONN) {
        struct sockaddr addr;
        socklen_t len = sizeof(addr);
        if (getpeername(fd->real_fd, &addr, &len) < 0 && errno == EINVAL) {
            *err = _ECONNRESET;
            // ...and remember it. The host keeps answering ENOTCONN for as
            // long as the fd exists, so this used to re-manufacture the same
            // ECONNRESET on every call while sock_poll went on reporting the
            // fd readable: poll says ready, recv says error, nothing changes.
            // chronyd sat at 106% of one core doing that -- 23748 pselect6 and
            // 47496 failing recvmmsg in 12 seconds of strace, on two fds. A
            // reset connection reports itself ONCE on every other system.
            fd->socket.conn_dead = true;
        }
    }
}

// Reading from a unix stream socket that never connected: EINVAL on Linux
// (unix_stream_read_generic), where Darwin says ENOTCONN. A seqpacket one is
// ENOTCONN on both. Called after sock_translate_err.
int unix_recv_unconnected_err(const struct fd *sock, int err) {
    if (err == _ENOTCONN && sock->socket.domain == AF_LOCAL_ && sock->socket.type == SOCK_STREAM_)
        return _EINVAL;
    return err;
}

// A socket error that has already been taken off the host, if any.
//
// Linux hands a pending socket error to whichever call asks first and then
// clears it. On Darwin that error lives in SO_ERROR, which is read-and-clear --
// and AOK reads it ITSELF: socket_tcp_connect_write_ready() runs on every
// sock_poll() of a stream socket. So by the time the guest's recv() arrives the
// host has nothing left to report and the read looks like a clean end-of-file.
//
// Measured rather than reasoned: a TCP peer resetting with SO_LINGER 0 makes
// recv() report ECONNRESET on the macOS host and on Linux 6.12 alike, and an
// AOK guest agreed -- until the guest called poll() first, after which the same
// recv() returned 0 bytes. "The peer reset me" and "the peer closed cleanly"
// are different answers, and every guest that polls before reading was getting
// the wrong one.
//
// getsockopt(SO_ERROR) already consulted this stash (see the fd.h comment on
// host_connect_error). The reads have to as well, for the same reason.
int sock_take_pending_error(struct fd *fd) {
    int err = fd->socket.host_connect_error;
    if (err == 0)
        return 0;
    fd->socket.host_connect_error = 0;
    if (err == ECONNREFUSED)
        sock_errq_owes(fd);
    return err_map(err);
}

// Whether a host socket error is one Linux would never have raised: the
// ECONNRESET Darwin leaves on an AF_UNIX datagram socket when the socket it is
// connected to closes (xnu's unp_drop, from the closing socket's unp_detach).
//
// On Linux that socket is simply idle. It stays pointed at the dead peer, no
// error is raised on it, and only its next send finds out. Measured on Linux
// 6.12, a socketpair whose peer has closed with nothing queued: epoll(EPOLLIN)
// reports nothing, poll(events=0) is 0, recv(MSG_DONTWAIT) is EAGAIN and
// SO_ERROR is 0. AOK passed Darwin's error through, as EPOLLIN (the pending
// error makes the host poll readable), as POLLERR (fs/poll.c's EVFILT_EXCEPT
// arm) and as ECONNRESET from recv -- whichever looked first, since the error
// is read-and-clear -- and a send took it too, failing a sendto() to a live
// address that Linux delivers. So every place that can take it off the host
// drops it.
bool sock_host_error_is_peer_gone(struct fd *fd, int host_err) {
    return host_err == ECONNRESET && fd != NULL && fd->ops == &socket_fdops &&
        sock_is_unix_dgram(fd);
}

// For a host recv or send that just failed: whether that was the error above,
// in which case it is gone now and the caller goes round again. Once per
// call. The failing call cleared it itself, except for a MSG_PEEK, which
// leaves a pending error in place -- so clear it here too, or a peek would
// loop.
bool sock_io_drop_peer_gone(struct fd *fd, bool *dropped) {
    if (*dropped || !sock_host_error_is_peer_gone(fd, errno))
        return false;
    int so_error;
    socklen_t so_error_len = sizeof(so_error);
    sock_host_so_error(fd->real_fd, &so_error, &so_error_len);
    *dropped = true;
    return true;
}

// The error for a send with no destination on an AF_UNIX socket the host has
// no connection for. Darwin says EDESTADDRREQ where Linux says ENOTCONN --
// except the first time on a datagram socket whose connected peer has since
// closed, which Linux reports as ECONNREFUSED, and only then disconnects (see
// dgram_peer_set in fs/fd.h). Measured on Linux 6.12, for send and write
// alike: ECONNREFUSED, then ENOTCONN. (For AF_INET both kernels use
// EDESTADDRREQ.)
int unix_send_unconnected_err(struct fd *sock, int err) {
    if (sock->socket.domain != AF_LOCAL_ || (err != _EDESTADDRREQ && err != _ENOTCONN))
        return err;
    if (sock->socket.type == SOCK_DGRAM_ && sock->socket.dgram_peer_set) {
        unix_dgram_repoint(sock, NULL);
        sock->socket.unix_peer_known = false;
        return _ECONNREFUSED;
    }
    return _ENOTCONN;
}

// A TCP socket that was never connected, or no longer is, is a pipe with nobody
// at the other end: EPIPE and its signal, where Darwin says ENOTCONN. (One the
// phone's sleep took away has said ECONNRESET by now, in sock_translate_err.)
int inet_send_unconnected_err(struct fd *sock, int err, bool nosignal) {
    if (err != _ENOTCONN || !inet_stream_ignores_dest(sock))
        return err;
    errno = EPIPE;
    return errno_map_flags(nosignal);
}

// ---- urgent data
//
// Darwin's recv(MSG_OOB | MSG_PEEK) uses the urgent byte up, and the program's
// own recv then finds none; its poll says POLLPRI of an end of file, and not of
// urgent data; and a kqueue says NOTE_OOB until the stream has been read to the
// mark, though the byte was taken before that. So a look takes the byte off the
// host and keeps it for the program, until that takes it or reads on past its
// place in the stream: Linux forgets a byte nobody took by then, too. Measured
// against Linux 6.12, before, at and past the mark, taken or not, in line or not.
#if defined(__APPLE__)
static pthread_mutex_t urgent_lock = PTHREAD_MUTEX_INITIALIZER;

static bool sock_mark_ahead_locked(struct fd *fd) {
    static int queue = -1; // one for everybody, a question at a time
    if (queue < 0) {
        queue = kqueue();
        if (queue < 0)
            return false;
        fcntl(queue, F_SETFD, FD_CLOEXEC);
    }
    struct kevent64_s ask = {.ident = (uintptr_t) fd->real_fd, .filter = EVFILT_EXCEPT,
        .flags = EV_ADD | EV_ONESHOT, .fflags = NOTE_OOB}, said;
    // (The flag: see real_poll_collect in fs/poll.c.)
    int n = kevent64(queue, &ask, 1, &said, 1, KEVENT_FLAG_IMMEDIATE, NULL);
    if (n == 0) {
        ask.flags = EV_DELETE;
        kevent64(queue, &ask, 1, NULL, 0, 0, NULL);
    }
    return n > 0 && !(said.flags & EV_ERROR) && (said.fflags & NOTE_OOB);
}
#endif

static bool sock_is_tcp(struct fd *fd) {
    return (fd->socket.domain == AF_INET_ || fd->socket.domain == AF_INET6_) &&
        fd->socket.type == SOCK_STREAM_ && fd->real_fd >= 0;
}

#if defined(__APPLE__)
// Take the urgent byte off the host, if there is one, and keep it. A newer one
// takes the place of one that is kept. *in_line: there is one, which is read
// with the rest (SO_OOBINLINE) and is not to be taken.
static void sock_keep_urgent_locked(struct fd *fd, bool *in_line) {
    *in_line = false;
    if (!sock_mark_ahead_locked(fd))
        return;
    int inlined = 0;
    socklen_t len = sizeof(inlined);
    if (getsockopt(fd->real_fd, SOL_SOCKET, SO_OOBINLINE, &inlined, &len) == 0 && inlined) {
        *in_line = true;
        return;
    }
    // A read stops at the mark, and so does a peek, which is how far it is.
    size_t left = 0;
    int mark = 0, waiting = 0;
    if (ioctl(fd->real_fd, SIOCATMARK, &mark) == 0 && mark == 0 &&
            ioctl(fd->real_fd, FIONREAD, &waiting) == 0 && waiting > 0) {
        char *peek = malloc((size_t) waiting);
        ssize_t n = peek != NULL ? recv(fd->real_fd, peek, (size_t) waiting, MSG_PEEK | MSG_DONTWAIT) : 0;
        free(peek);
        left = n > 0 ? (size_t) n : 0;
    }
    if (recv(fd->real_fd, &fd->urgent_byte, 1, MSG_OOB | MSG_DONTWAIT) == 1) {
        fd->urgent_left = left;
        fd->urgent_held = true;
    }
}
#endif

// Whether a TCP socket holds urgent data nobody has read, Linux's EPOLLPRI.
bool sock_urgent(struct fd *fd) {
    if (!sock_is_tcp(fd))
        return false;
#if defined(__APPLE__)
    bool in_line;
    pthread_mutex_lock(&urgent_lock);
    sock_keep_urgent_locked(fd, &in_line);
    bool urgent = fd->urgent_held || in_line;
    pthread_mutex_unlock(&urgent_lock);
    return urgent;
#else
    struct pollfd p = {.fd = fd->real_fd, .events = POLLPRI};
    return poll(&p, 1, 0) > 0 && (p.revents & POLLPRI);
#endif
}

// The program has read `n` bytes of the stream.
void sock_urgent_passed(struct fd *fd, size_t n) {
#if defined(__APPLE__)
    pthread_mutex_lock(&urgent_lock);
    if (n > fd->urgent_left)
        fd->urgent_held = false;
    else
        fd->urgent_left -= n;
    pthread_mutex_unlock(&urgent_lock);
#else
    (void) fd, (void) n;
#endif
}

// recvmsg, but for MSG_OOB from a TCP socket, whose byte may be here already.
ssize_t sock_host_recvmsg(struct fd *fd, struct msghdr *msg, int flags) {
#if defined(__APPLE__)
    if ((flags & MSG_OOB) && sock_is_tcp(fd)) {
        bool in_line;
        ssize_t n = -1;
        pthread_mutex_lock(&urgent_lock);
        sock_keep_urgent_locked(fd, &in_line);
        if (fd->urgent_held) {
            n = 0;
            for (int i = 0; i < (int) msg->msg_iovlen && n == 0; i++) {
                if (msg->msg_iov[i].iov_len > 0) {
                    *(char *) msg->msg_iov[i].iov_base = fd->urgent_byte;
                    n = 1;
                }
            }
            if (!(flags & MSG_PEEK))
                fd->urgent_held = false;
            msg->msg_flags = MSG_OOB;
            msg->msg_controllen = 0;
            msg->msg_namelen = 0;
        }
        pthread_mutex_unlock(&urgent_lock);
        if (n >= 0)
            return n;
    }
#endif
    return recvmsg(fd->real_fd, msg, flags);
}

#if defined(__APPLE__)
// iCloud Private Relay takes over a connection to port 80: the socket is iOS's
// networkserviceproxy's from the connect on (a "flow divert"), and its TCP never
// leaves TCPS_CLOSED, neither while the relay is asked nor once it is connected
// and carries data. Taken at its word it was a socket nobody had connected, and
// poll said POLLOUT|POLLHUP of it at once, where a connecting one says nothing:
// programs wrote too early, had an error, and gave up, and plain HTTP did not
// work on a device with the relay on. So CLOSED is asked about: a socket with a
// peer is connected, and one that was told to connect and has nothing to say yet
// is connecting. (A connection that failed does say so: the host's poll has
// POLLHUP for it, and goes on having it once the error has been read.)
int sock_darwin_tcp_state(struct fd *fd, int state) {
    enum { closed, syn_sent = 2, established = 4 };     // netinet/tcp_fsm.h, which iOS does not ship
    if (state != closed || fd->socket.listening)
        return state;
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    if (getpeername(fd->real_fd, (struct sockaddr *) &peer, &len) == 0)
        return established;
    struct pollfd now = {.fd = fd->real_fd, .events = POLLIN | POLLOUT};
    return atomic_load(&fd->socket.host_connecting) && !host_poll_now(&now) ? syn_sent : closed;
}
#endif

// Whether a TCP socket is in no connection and none is being made.
static bool sock_tcp_is_closed(struct fd *fd) {
#if defined(__APPLE__)
    if ((fd->socket.domain != AF_INET_ && fd->socket.domain != AF_INET6_) || fd->socket.type != SOCK_STREAM_)
        return false;
    struct tcp_connection_info info;
    socklen_t len = sizeof(info);
    return getsockopt(fd->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &len) == 0 &&
        sock_darwin_tcp_state(fd, info.tcpi_state) == 0; // TCPS_CLOSED
#else
    (void) fd; // a Linux host has said so itself
    return false;
#endif
}

size_t sock_peek_offset(const struct fd *sock, int host_flags) {
    int32_t offset = (int32_t) __atomic_load_n(&sock->socket.so_peek_off, __ATOMIC_RELAXED);
    return (host_flags & MSG_PEEK) && sock->socket.type == SOCK_STREAM_ && offset > 0 ? (size_t) offset : 0;
}

void sock_peek_moved(struct fd *sock, bool peek, size_t n) {
    int32_t offset = (int32_t) __atomic_load_n(&sock->socket.so_peek_off, __ATOMIC_RELAXED);
    if (offset < 0 || n == 0)
        return;
    int64_t to = peek ? (int64_t) offset + (int64_t) n : (int64_t) offset - (int64_t) n;
    __atomic_store_n(&sock->socket.so_peek_off, (dword_t) (to < 0 ? 0 : to > INT32_MAX ? INT32_MAX : to), __ATOMIC_RELAXED);
}

// Darwin peeks from the front alone, so what is before the offset is peeked at
// too, into a buffer nobody reads, over and over.
#define PEEK_SINK (64 * 1024)
ssize_t sock_peek_past(struct fd *sock, struct msghdr *msg, size_t skip, int host_flags, bool *nap) {
    size_t sink_size = skip / 512 > PEEK_SINK ? skip / 512 + 1 : PEEK_SINK;
    size_t sinks = (skip + sink_size - 1) / sink_size;
    struct iovec *iov = malloc((sinks + msg->msg_iovlen) * sizeof(*iov));
    char *sink = malloc(sink_size);
    ssize_t res = -1;
    int err = ENOMEM;
    *nap = false;
    if (iov != NULL && sink != NULL) {
        for (size_t i = 0, left = skip; i < sinks; i++) {
            size_t n = left < sink_size ? left : sink_size;
            iov[i] = (struct iovec) {.iov_base = sink, .iov_len = n};
            left -= n;
        }
        memcpy(&iov[sinks], msg->msg_iov, (size_t) msg->msg_iovlen * sizeof(*iov));
        struct msghdr all = *msg;
        all.msg_iov = iov;
        all.msg_iovlen = sinks + msg->msg_iovlen;
        res = recvmsg(sock->real_fd, &all, host_flags);
        err = errno;
        msg->msg_namelen = all.msg_namelen;
        msg->msg_controllen = all.msg_controllen;
        msg->msg_flags = all.msg_flags;
        if (res > (ssize_t) skip) {
            res -= (ssize_t) skip;
        } else if (res > 0) {
            // All of it has been peeked at: the end, if there is no more to come.
            struct pollfd read_side = {.fd = sock->real_fd, .events = POLLIN};
#if defined(__APPLE__)
            const short ended = POLLHUP;
#else
            const short ended = POLLHUP | POLLRDHUP;
            read_side.events |= POLLRDHUP;
#endif
            if (host_poll_now(&read_side) && (read_side.revents & ended)) {
                res = 0;
            } else {
                res = -1;
                err = EAGAIN;
                *nap = true;
            }
        }
    }
    free(iov);
    free(sink);
    errno = err;
    return res;
}

// Is this a TCP socket with no connection, made or being made?
bool sock_tcp_unconnected(struct fd *fd) {
    if (net_stack_connecting(fd))
        return false;
    if (fd->socket.net_emul)
        return fd->socket.net_emul_dest_port == 0 || net_stack_no_connection(fd) || net_emul_pair_over(fd);
#if defined(__APPLE__)
    return sock_tcp_is_closed(fd);
#else
    struct tcp_info info;
    socklen_t len = sizeof(info);
    return (fd->socket.domain == AF_INET_ || fd->socket.domain == AF_INET6_) && fd->socket.type == SOCK_STREAM_ &&
        getsockopt(fd->real_fd, IPPROTO_TCP, TCP_INFO, &info, &len) == 0 && info.tcpi_state == TCP_CLOSE;
#endif
}

static int sock_poll(struct fd *fd) {
    if (sock_is_devlog_sink(fd))
        return POLL_WRITE;
    if (sock_is_initctl_sink(fd))
        return POLL_READ | POLL_WRITE | POLL_HUP;
    if (fd->real_fd < 0) {
        int types = POLL_WRITE;
        // netlink_reply_lock (and the fields it guards) only exists in the
        // "socket" arm of fd->'s union -- other real_fd<0 fd kinds (e.g.
        // Pasteboard) alias the same bytes for unrelated fields, so this
        // must stay gated on the domain check.
        if (fd->socket.domain == AF_NETLINK_) {
            lock(&fd->socket.netlink_reply_lock, 0);
            if (fd->socket.netlink_reply_off < fd->socket.netlink_reply_len)
                types |= POLL_READ;
            if (fd->socket.netlink_overrun)
                types |= POLL_ERR;      // the pending ENOBUFS
            unlock(&fd->socket.netlink_reply_lock);
        }
        return types;
    }
    // Rebuilt by a checkpoint restore with its peer already closed. Unlike
    // conn_dead just below, there IS an end-of-file waiting here, and that is
    // the whole point: Linux reports a peer-closed socket as readable for
    // exactly that reason, because a read returns 0. So POLL_READ belongs
    // alongside POLL_HUP. Without it a program that waits for POLLIN before
    // reading never reads the end-of-file it is being told about -- measured
    // as revents 0x18 on a restored socket, the failure
    // docs/historical/build_555_musts.md item 4 describes. Placed ahead of the
    // half-close discriminator below on purpose: there is no live peer to ask
    // with a zero-length send, and no half-close to tell apart.
    if (fd->socket.ckpt_hungup)
        return POLL_READ | POLL_HUP;
    // The connection is gone for good -- iOS killed it while the device slept,
    // and sock_translate_err has already said so once. Report what Linux shows
    // for a dead connection, and specifically NOT POLL_READ: a poll loop that
    // is told "readable" and then handed an error by every recv is exactly the
    // 100%-CPU spin this flag exists to end. A reader still wakes, because
    // select counts POLL_HUP and POLL_ERR as readable (kernel/poll.c's
    // SELECT_READ, matching Linux), and gets the end-of-file the read paths
    // now return.
    if (fd->socket.conn_dead)
        return POLL_ERR | POLL_HUP;
    int through_tun = net_stack_poll(fd);
    if (through_tun >= 0)
        return through_tun;
    int types = realfs_poll(fd);
    if (fd->socket.domain == PF_PACKET_)
        return packet_poll(fd, types) | POLL_WRITE | (packet_failed(fd) ? POLL_ERR : 0);
    if ((types & POLL_READ) && sock_hears_some(fd)) {
        sock_hearing(fd, true);
        int heard = sock_ping_heard(fd);
        sock_hearing(fd, false);
        if (heard == 0)
            types &= ~POLL_READ;
        else if (heard < 0 && fd->socket.host_connect_error == 0)
            fd->socket.host_connect_error = errno;  // (the look took it off the socket)
    }
    if (fd->socket.net_emul_pair != 0)
        return net_emul_pair_poll(fd, types);
    if ((types & POLL_READ) && atomic_load(&fd->socket.errq) != NULL && !fd->socket.net_emul && fd->socket.type == SOCK_DGRAM_) {
        // (Darwin calls an error something to read.)
        char byte;
        if (recv(fd->real_fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0) {
            types &= ~POLL_READ;
            if (errno != EAGAIN && errno != EINTR && fd->socket.host_connect_error == 0)
                fd->socket.host_connect_error = errno;
        }
    }
    if (sock_failed_dgram(fd) || sock_errq_any(fd))
        types |= POLL_ERR;      // (net_emul_dgram_error, net_main_dgram_error)
    // A unix stream or seqpacket socket that is not connected -- never was,
    // or only bound, or its connect() failed -- is POLLOUT|POLLHUP on Linux
    // (unix_poll: a connection-based socket in TCP_CLOSE hangs up; measured
    // 0x14 on 6.12), and nothing at all on Darwin, so a poll on one waited
    // for ever. labwc did exactly that on the 5th-gen iPad after Xwayland
    // crashed: its window manager waited on such a socket and the whole
    // desktop froze. Asked only when the host reported nothing, which a
    // connected socket almost never does (it is writable), and never of a
    // listener, which Linux also reports as nothing.
    if (types == 0 && (fd->socket.domain == AF_LOCAL_ || fd->socket.net_emul) && !fd->socket.listening &&
            (fd->socket.type == SOCK_STREAM_ || fd->socket.type == SOCK_SEQPACKET_)) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        if (getpeername(fd->real_fd, (struct sockaddr *) &peer, &peer_len) < 0 &&
                errno == ENOTCONN)
            return POLL_WRITE | POLL_HUP | (fd->socket.host_connect_error != 0 ? POLL_ERR : 0);
    }
    // And a TCP socket that has yet to connect, the same (tcp_poll, of one in
    // TCP_CLOSE) -- not one still connecting, of which Linux says nothing.
    // It may also have been refused since the host was asked: its error is then
    // still the host's to tell, and there is an end to read as well. (A socket
    // that let go of its peer has its error kept already, and has none.)
    if (types == 0 && !fd->socket.listening && sock_tcp_is_closed(fd)) {
        int error = 0;
        socklen_t len = sizeof(error);
        if (fd->socket.host_connect_error != 0)
            return POLL_WRITE | POLL_HUP | POLL_ERR;
        if (sock_host_so_error(fd->real_fd, &error, &len) < 0 || error == 0)
            return POLL_WRITE | POLL_HUP;
        fd->socket.host_connect_error = error;
        return POLL_READ | POLL_RDHUP | POLL_WRITE | POLL_HUP | POLL_ERR;
    }
    // An AF_UNIX datagram socket whose peer has closed polls readable on
    // Darwin, for the pending error Linux never raises (see
    // sock_host_error_is_peer_gone). Take it off, and look again. Only when
    // the host said readable, so an idle socket pays nothing; any other
    // error is kept for the guest, as every internal SO_ERROR read keeps it.
    if ((types & POLL_READ) && sock_is_unix_dgram(fd)) {
        int so_error = 0;
        socklen_t so_error_len = sizeof(so_error);
        if (sock_host_so_error(fd->real_fd, &so_error, &so_error_len) == 0 &&
                so_error != 0) {
            if (sock_host_error_is_peer_gone(fd, so_error))
                types = realfs_poll(fd);
            else if (fd->socket.host_connect_error == 0)
                fd->socket.host_connect_error = so_error;
        }
    }
    if (sock_is_unix_dgram(fd)) {
        // The host was not told of a shutdown (unix_shutdown).
        const uint8_t shut = atomic_load(&fd->socket.shut);
        return types | (shut & 1 ? POLL_READ | POLL_RDHUP : 0) | (shut == 3 ? POLL_HUP : 0);
    }
    // Darwin's poll() answers POLLHUP when EITHER direction is down, and gives
    // no way to tell which. Linux keeps them apart: EPOLLRDHUP (with EPOLLIN)
    // once there is nothing more to read, EPOLLHUP only once both directions
    // are down. Reporting HUP for a half-close is provably wrong -- the socket
    // is still writable, and a program treats EPOLLHUP as "connection over"
    // and drops it.
    //
    // So ask about each direction. The read side first, with a poll for
    // POLLIN alone: that registers only Darwin's read filter, whose EOF means
    // the peer shut its side (or we shut our read side, which Linux also
    // reports as RDHUP). Without it there is no RDHUP and no HUP at all, and
    // the POLLHUP came from our OWN shutdown(SHUT_WR): Linux reports that as
    // writable and nothing else (measured, 0x4 where AOK said OUT|HUP|RDHUP
    // 0x2014, docs/historical/build_556_musts.md §3). It matters because the
    // usual reason to shut down writing is to wait for the reply, and HUP
    // said none would come.
    //
    // Then the write side, with a zero-length send: a single syscall with
    // nothing to clean up, it transmits no segment, leaves pending inbound
    // data alone, and returns EPIPE exactly when our own write direction has
    // gone. (SIGPIPE is ignored process-wide -- kernel/init.c -- so it cannot
    // fire here.) That alone could not tell our own half-close from the
    // peer's full close, which is why it is asked second. Only for
    // connection-oriented sockets: on a datagram socket a zero-length send
    // would put an empty datagram on the wire.
    bool tcp_over = false;
    if ((types & POLL_HUP) &&
            (fd->socket.type == SOCK_STREAM_ || fd->socket.type == SOCK_SEQPACKET_)) {
        types &= ~POLL_HUP;
        struct pollfd read_side = {.fd = fd->real_fd, .events = POLLIN};
        if (host_poll_now(&read_side) && (read_side.revents & POLLHUP)) {
            types |= POLL_RDHUP;
            if (sock_host_write_side_is_over(fd)) {
                types |= POLL_HUP;
                // TCP that is over can be read and written without waiting, and
                // says so of an error it has yet to report.
                if (fd->socket.domain == AF_INET_ || fd->socket.domain == AF_INET6_) {
                    int error = 0;
                    socklen_t len = sizeof(error);
                    if (fd->socket.host_connect_error == 0 && sock_host_so_error(fd->real_fd, &error, &len) == 0)
                        fd->socket.host_connect_error = error;
                    types |= POLL_READ | (fd->socket.host_connect_error != 0 ? POLL_ERR : 0);
                    tcp_over = true;
                } else {
                    // A local one as well: the end is there to read, and what it
                    // was not told yet is that the other closed on its data.
                    types |= POLL_READ | POLL_WRITE | (fd->socket.host_connect_error != 0 ? POLL_ERR : 0);
                }
            }
        }
    }
#if defined(__APPLE__)
    // Darwin says POLLPRI of an end of file, where Linux says it of urgent
    // data, and does not say it of that: see sock_urgent, which poll_look asks.
    types &= ~POLL_PRI;
    if (types & POLL_WRITE)
        sock_trace_tcp_info("poll-write", fd);
    if ((types & POLL_WRITE) && !socket_tcp_connect_write_ready(fd))
        types &= ~POLL_WRITE;
    // Refused since the host was asked above: that look found the error, and the
    // connection is over as it would be for the next caller to ask.
    if ((types & POLL_WRITE) && fd->socket.host_connect_error != 0 && sock_tcp_is_closed(fd))
        types |= POLL_READ | POLL_RDHUP | POLL_HUP | POLL_ERR;
#endif
    if (tcp_over)
        types |= POLL_WRITE;
    return types;
}

static ssize_t sock_read(struct fd *fd, void *buf, size_t size) {
    if (sock_is_initctl_sink(fd))
        return 0;
    if (fd->socket.domain == PF_PACKET_) {
        struct iovec iov = {.iov_base = buf, .iov_len = size};
        struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
        return size == 0 ? 0 : packet_recvmsg(fd, &msg, 0, NULL);
    }
    if (fd->socket.domain == AF_NETLINK_) {
        // Mirror recvfrom()/recvmsg(): deliver the buffered netlink reply to a
        // bare read()/readv() too, waiting for one the same way when the
        // socket blocks.
        //
        // Except for a read of nothing, which Linux's sock_read_iter answers
        // with 0 before it looks at the queue. Now that an empty queue waits,
        // passing it on would block a zero-length read until a message came
        // -- and then eat that message, which recvmsg does and read does not.
        if (size == 0)
            return 0;
        struct iovec iov = {
            .iov_base = buf,
            .iov_len = size,
        };
        struct msghdr msg = {
            .msg_iov = &iov,
            .msg_iovlen = 1,
        };
        return netlink_handle_recvmsg(fd, &msg, 0);
    }
    if (fd->real_fd < 0)
        return _EOPNOTSUPP;
    // As for netlink above: a read of nothing is over before it looks.
    if (size == 0)
        return 0;
    if (fd->socket.domain == AF_LOCAL_) {
        // The peer handshake waits with none of the guest's timeout, so an
        // interruption there is an untimed wait's: restartable.
        int err = unix_socket_finish_peer(fd);
        if (err < 0)
            return signal_restart_or_eintr(err);
    }
    // AF_LOCAL datagrams arrive with an in-band cred header (see struct
    // unix_dgram_cred_hdr): land it in a scratch struct via a 2-iov recvmsg
    // so the caller's buffer receives only real payload.
    bool unix_dgram = sock_is_unix_dgram(fd);
    struct unix_dgram_cred_hdr dgram_hdr = {};
    struct iovec dgram_iov[2] = {
        {.iov_base = &dgram_hdr, .iov_len = sizeof(dgram_hdr)},
        {.iov_base = buf, .iov_len = size},
    };
    struct msghdr dgram_msg = {.msg_iov = dgram_iov, .msg_iovlen = 2};
    bool unix_seqpacket = sock_is_unix_seqpacket(fd);
    struct unix_seqpacket_hdr seq_hdr = {};
    ssize_t res = net_stack_ready(fd, !socket_call_is_blocking(fd, 0));
    if (res < 0)
        return res;
    struct socket_io_wait wait = {};
    bool peer_gone_dropped = false;
    socket_force_host_nonblock(fd);
    TASK_MAY_BLOCK {
        while (1) {
            // (Asked each time round: a rule may come while this waits.)
            const bool host_ping = sock_hears_some(fd);
            if (host_ping)
                sock_hearing(fd, true);
            errno = 0;
            if (unix_dgram) {
                res = recvmsg(fd->real_fd, &dgram_msg, 0);
            } else if (unix_seqpacket) {
                struct iovec room = {.iov_base = buf, .iov_len = size};
                struct msghdr one = {.msg_iov = &room, .msg_iovlen = 1};
                res = unix_seqpacket_recvmsg(fd, &one, 0, &seq_hdr);
            } else if (host_ping && (res = sock_ping_heard(fd)) <= 0) {
                if (res == 0)
                    errno = EAGAIN;
                res = -1;
            } else {
                res = read(fd->real_fd, buf, size);
            }
            if (host_ping) {
                res = dgram_filter_cut(fd, res);
                sock_hearing(fd, false);
            }
            if (res >= 0)
                break;
            if (sock_io_drop_peer_gone(fd, &peer_gone_dropped))
                continue;
            // Before the retry check, whose pending-signal test takes a lock
            // and can clobber errno.
            bool host_eintr = errno == EINTR;
            if (socket_should_retry_io_eintr(fd, 0))
                continue;
            if (host_eintr) {
                // A guest signal cut the host call itself short.
                //
                // break, not a goto past the loop: this loop is the whole
                // body of TASK_MAY_BLOCK, a for loop whose end clears
                // io_block, and a goto out of it skips that. read(2)'s own
                // TASK_MAY_BLOCK hid it, but nothing here should rely on that.
                res = socket_intr_errno(fd, POLLIN, &wait);
                errno = 0;
                break;
            }
            if (unix_dgram_read_over(fd, 0)) {
                res = 0;
                break;
            }
            if (socket_should_retry_io_eagain(fd, 0)) {
                int wait_err = socket_wait_ready(fd, POLLIN, &wait);
                if (wait_err < 0) {
                    res = wait_err;
                    errno = 0;
                    break;
                }
                continue;
            }
            break;
        }
    }
    if (fd->socket.net_emul_icmp && res > 0) {
        // (A read reports no sender, but takes the message's all the same.)
        bool v6;
        uint8_t from[16];
        net_emul_icmp_from_take(fd, false, &v6, from);
    }
    if (res <= 0) {
        // A pending socket error outranks both EOF and EAGAIN, and AOK's own
        // poll probe may already have taken it off the host. See
        // sock_take_pending_error.
        int pending = sock_take_pending_error(fd);
        if (pending != 0) {
            sock_trace("read", fd, -1, pending);
            return pending;
        }
    }
    if (res < 0) {
        if (res > -4096 && res < 0 && errno == 0)
            return res;
        if (socket_should_map_unix_eperm_to_eagain(fd, 0)) {
            sock_x11_event("read-eagain", fd, -1, _EAGAIN, size);
            return _EAGAIN;
        }
        int err = errno_map();
        bool was_dead = fd->socket.conn_dead;
        sock_translate_err(fd, &err);
        err = unix_recv_unconnected_err(fd, err);
        // Already reported; a connection that is gone reads EOF from here on.
        if (was_dead && err == _ECONNRESET) {
            sock_trace("read", fd, 0, 0);
            return 0;
        }
        sock_trace("read", fd, -1, err);
        if (err == _EAGAIN)
            sock_x11_event("read-eagain", fd, -1, err, size);
        else
            sock_x11_event("read-err", fd, -1, err, size);
        return err;
    }
    // See the recvfrom path: plain read() discards the parcel.
    if (unix_seqpacket && res >= 0 && seq_hdr.scm_cookie != 0) {
        struct scm *dropped = unix_dgram_scm_take(seq_hdr.scm_cookie);
        if (dropped != NULL)
            scm_free(dropped);
    }
    if (unix_dgram && res >= (ssize_t) sizeof(dgram_hdr) &&
            dgram_hdr.magic == UNIX_DGRAM_CRED_MAGIC) {
        res -= sizeof(dgram_hdr);
        // See the recvfrom path: plain read() discards the parcel.
        if (dgram_hdr.scm_cookie != 0) {
            struct scm *dropped = unix_dgram_scm_take(dgram_hdr.scm_cookie);
            if (dropped != NULL)
                scm_free(dropped);
        }
    }
    if (fd->urgent_held && res > 0)
        sock_urgent_passed(fd, (size_t) res);
    sock_peek_moved(fd, false, (size_t) res);
    sock_trace("read", fd, res, 0);
    if (res == 0)
        sock_x11_event("read-eof", fd, 0, 0, size);
    return res;
}

static ssize_t sock_write(struct fd *fd, const void *buf, size_t size) {
    if (sock_is_devlog_sink(fd) || sock_is_initctl_sink(fd)) {
        return size;
    }
    // Connected to port 0: sent as far as the writer is told (sendto above).
    if (fd->socket.inet_port0_peer)
        return size;
    if (fd->socket.domain == AF_NETLINK_) {
        // Netlink sockets are emulated in-process (real_fd < 0), so route a bare
        // write()/writev() through the same request handler as sendto()/sendmsg().
        // BusyBox's `ip` (and other tools) issue the rtnetlink dump request with
        // write() rather than send(); without this they hit the real_fd < 0 guard
        // below and get EOPNOTSUPP ("ip: write error: Not supported").
        struct iovec iov = {
            .iov_base = (void *) buf,
            .iov_len = size,
        };
        struct msghdr msg = {
            .msg_iov = &iov,
            .msg_iovlen = 1,
        };
        return netlink_handle_sendmsg(fd, &msg);
    }
    if (fd->real_fd < 0)
        return _EOPNOTSUPP;
    sock_trace_write_preview(fd, buf, size);
    // AF_LOCAL datagrams carry the sender's guest creds in-band; see
    // struct unix_dgram_cred_hdr.
    bool unix_dgram = sock_is_unix_dgram(fd);
    struct unix_dgram_cred_hdr dgram_hdr;
    struct iovec dgram_iov[2];
    struct msghdr dgram_msg = {};
    if (unix_dgram) {
        unix_dgram_cred_hdr_fill(fd, &dgram_hdr);
        dgram_iov[0] = (struct iovec) {.iov_base = &dgram_hdr, .iov_len = sizeof(dgram_hdr)};
        dgram_iov[1] = (struct iovec) {.iov_base = (void *) buf, .iov_len = size};
        dgram_msg.msg_iov = dgram_iov;
        dgram_msg.msg_iovlen = 2;
    }
    // A connected datagram socket of a private network namespace: connect()
    // only recorded where it goes (see sys_connect_common).
    struct sockaddr_max_ emul_dest;
    uint_t emul_dest_len = 0;
    bool emul_to = false;
    if (fd->socket.net_emul_icmp)
        return net_emul_icmp_send(fd, buf, size, NULL);
    if (fd->socket.domain == PF_PACKET_)
        return packet_send(fd, buf, size, NULL, 0);
    if (fd->socket.net_emul && sock_net_emul_dgram(fd)) {
        enum net_emul_to to;
        struct net_fwd_path path;
        int emul_err = net_emul_send_dest(fd, false, &emul_dest, &emul_dest_len, 0, &to, &path);
        if (emul_err == 0 && to == NET_EMUL_TO_STACK)
            emul_err = net_stack_udp_path(&path, buf, size);
        if (emul_err < 0)
            return emul_err;
        if (net_packet_any() && to != NET_EMUL_TO_STACK)
            net_packet_datagram(&path.from, buf, size);
        if (to == NET_EMUL_TO_NOBODY)
            net_emul_lost(&path, buf, size);
        if (to == NET_EMUL_TO_NOBODY || to == NET_EMUL_TO_STACK)
            return (ssize_t) size;
        emul_to = to == NET_EMUL_TO_ADDR;
    }
    const int told = fd->socket.net_emul ? 0 : sock_errq_pending(fd);
    if (told != 0)
        return told;
    if (sock_is_host_ping(fd)) {
        void *own = malloc(size != 0 ? size : 1);
        if (own == NULL)
            return _ENOMEM;
        memcpy(own, buf, size);
        struct iovec iov = {.iov_base = own, .iov_len = size};
        ssize_t sent = sock_ping_request(fd, &iov, 1);
        if (sent == 0)
            sent = net_main_send_icmp(fd, &iov, 1, NULL);
        if (sent == NET_MAIN_HOSTS) {
            sent = send(fd->real_fd, own, size, 0);
            if (sent < 0)
                sent = errno_map();
        }
        free(own);
        return sent;
    }
    if (sock_is_icmp(fd)) {
        struct iovec iov = {.iov_base = (void *) buf, .iov_len = size};
        int sent = net_main_send_icmp(fd, &iov, 1, NULL);
        if (sent != NET_MAIN_HOSTS)
            return sent;
    }
    if (inet_dgram_send_wanted(fd, 0, NULL)) {
        struct iovec iov = {.iov_base = (void *) buf, .iov_len = size};
        return inet_dgram_send(fd, &iov, 1, emul_to ? &emul_dest : NULL, emul_dest_len, 0, NULL);
    }
    if (unix_dgram_too_long(fd, size))
        return _EMSGSIZE;
    ssize_t res = net_stack_ready(fd, !socket_call_is_blocking(fd, 0));
    if (res < 0)
        return res;
    // Plain write(2) on a socket is how most guests actually send, and a
    // blocking one must not come back short. See the sendto path: the host
    // call is nonblocking now so a fatal signal can reach a parked task, which
    // makes finishing the request our job.
    bool send_all = !unix_dgram && socket_call_is_blocking(fd, 0) && socket_is_stream(fd);
    size_t sent = 0;
    struct socket_io_wait wait = {};
    socket_force_host_nonblock(fd);
    bool unix_seqpacket = sock_is_unix_seqpacket(fd), udp = sock_is_udp(fd);
    TASK_MAY_BLOCK {
        while (1) {
            errno = 0;
            if (unix_dgram) {
                res = unix_dgram_host_sendmsg(fd, &dgram_msg, 0);
            } else if (unix_seqpacket) {
                struct iovec whole = {.iov_base = (void *) buf, .iov_len = size};
                struct msghdr one = {.msg_iov = &whole, .msg_iovlen = 1};
                res = unix_seqpacket_sendmsg(fd, &one, 0, 0, NULL);
            } else if (udp) {
                struct iovec whole = {.iov_base = (void *) buf, .iov_len = size};
                struct msghdr one = {
                    .msg_name = emul_to ? (void *) &emul_dest : NULL, .msg_namelen = emul_to ? emul_dest_len : 0,
                    .msg_iov = &whole, .msg_iovlen = 1,
                };
                res = udp_host_sendmsg(fd, &one, 0);
            } else {
                res = write(fd->real_fd, (const char *) buf + sent, size - sent);
                if (res < 0 && net_emul_pair_takes(fd, errno))
                    res = (ssize_t) (size - sent);
            }
            if (res >= 0) {
                if (!send_all)
                    break;
                sent += (size_t) res;
                if (res == 0 || sent >= size) {
                    res = (ssize_t) sent;
                    break;
                }
                int wait_err = socket_wait_ready(fd, POLLOUT, &wait);
                if (wait_err < 0) {
                    res = (ssize_t) sent;
                    break;
                }
                continue;
            }
            unix_dgram_queue_full(fd, &wait);
            bool host_eintr = errno == EINTR; // see sock_read
            if (socket_should_retry_io_eintr(fd, 0))
                continue;
            if (host_eintr) {
                // A guest signal cut the host call itself short. break, as in
                // sock_read: a goto out of TASK_MAY_BLOCK leaves io_block set.
                res = sent > 0 ? (ssize_t) sent : socket_intr_errno(fd, POLLOUT, &wait);
                errno = 0;
                break;
            }
            if ((errno == EAGAIN || errno == EWOULDBLOCK) &&
                    socket_call_is_blocking(fd, 0)) {
                int wait_err = socket_wait_ready(fd, POLLOUT, &wait);
                if (wait_err < 0) {
                    res = sent > 0 ? (ssize_t) sent : wait_err;
                    break;
                }
                continue;
            }
            if (sent > 0)
                res = (ssize_t) sent;
            break;
        }
    }
    if (res < 0) {
        if (res > -4096 && res < 0 && errno == 0)
            return res;
        if (socket_should_map_unix_eperm_to_eagain(fd, 0)) {
            sock_trace("write", fd, -1, _EAGAIN);
            sock_x11_event("write-eagain", fd, -1, _EAGAIN, size);
            return _EAGAIN;
        }
        int err = errno_map_flags(fd->socket.type != SOCK_STREAM_);
        sock_translate_err(fd, &err);
        err = inet_send_unconnected_err(fd, err, false);
        err = unix_send_unconnected_err(fd, err);
        sock_trace("write", fd, -1, err);
        if (err == _EAGAIN)
            sock_x11_event("write-eagain", fd, -1, err, size);
        else
            sock_x11_event("write-err", fd, -1, err, size);
        return err;
    }
    if (unix_dgram && res >= (ssize_t) sizeof(dgram_hdr))
        res -= sizeof(dgram_hdr);
    sock_trace("write", fd, res, 0);
    if ((size_t) res != size)
        sock_x11_event("write-short", fd, res, 0, size);
    return res;
}

// The requests ifconfig and older VPN clients set a link up with.
static bool net_ns_if_sets(int cmd) {
    return cmd == SIOCSIFADDR_ || cmd == SIOCSIFNETMASK_ || cmd == SIOCSIFBRDADDR_ || cmd == SIOCSIFDSTADDR_ ||
        cmd == SIOCSIFNAME_ || cmd == SIOCSIFHWADDR_ || cmd == SIOCSIFTXQLEN_;
}

static int net_ns_if_set(struct net_namespace *ns, int cmd, const char *name, const struct ifreq_ *ifreq) {
    // The queue's length is for the machine's own root (dev_ioctl), here too.
    if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_) || cmd == SIOCSIFTXQLEN_)
        return _EPERM;
    const bool lo = strcmp(name, "lo") == 0;
    struct net_vif_info vif;
    if (!lo && net_vif_get(ns, 0, name, &vif) != 0)
        return _ENODEV;
    if (cmd == SIOCSIFNAME_) {
        char to[IFNAMSIZ_ + 1] = "";
        memcpy(to, &ifreq->ifr_ifru, IFNAMSIZ_);
        if (to[0] == '\0')
            return _EINVAL;
        // ("lo" keeps its name, which Linux would let it change.)
        if (lo || strcmp(to, "lo") == 0)
            return lo && strcmp(to, "lo") == 0 ? 0 : lo ? _EBUSY : _EEXIST;
        return net_vif_change(ns, vif.index, &(struct net_vif_change) {.up = -1, .name = to});
    }
    if (cmd == SIOCSIFHWADDR_) {
        const uint8_t *mac = (const uint8_t *) ifreq->ifr_ifru.addr.data;
        if (ifreq->ifr_ifru.addr.family != (lo ? ARPHRD_LOOPBACK_ : vif.ether ? ARPHRD_ETHER_ : ARPHRD_NONE_))
            return _EINVAL;
        if (lo)
            return 0;
        if (!vif.ether)
            return _EOPNOTSUPP;
        if (mac[0] & 1)
            return _EADDRNOTAVAIL;
        return net_vif_change(ns, vif.index, &(struct net_vif_change) {.up = -1, .mac = mac});
    }
    const struct sockaddr_in_ *in = (const struct sockaddr_in_ *) &ifreq->ifr_ifru.addr;
    const uint8_t *addr = (const uint8_t *) &in->sin_addr;
    if (cmd == SIOCSIFADDR_) {
        if (in->sin_family != AF_INET_ || addr[0] >= 224)
            return _EINVAL;
        if (lo) {
            // (Its address is 127.0.0.1 or none.)
            if (in->sin_addr != 0 && in->sin_addr != htonl(INADDR_LOOPBACK))
                return _EINVAL;
            atomic_store(&ns->lo_addr4, in->sin_addr != 0);
            return 0;
        }
        return net_vif_set_address4(ns, vif.index, NET_VIF_ADDR4_LOCAL, addr);
    }
    if (lo && !atomic_load(&ns->lo_addr4))
        return _EADDRNOTAVAIL;
    uint32_t mask = ntohl(in->sin_addr);
    if (cmd == SIOCSIFNETMASK_ && (~mask & (~mask + 1)) != 0)
        return _EINVAL;             // ones after zeroes
    if (cmd == SIOCSIFDSTADDR_ && addr[0] >= 224)
        return _EINVAL;
    return lo ? 0 : net_vif_set_address4(ns, vif.index,
            cmd == SIOCSIFNETMASK_ ? NET_VIF_ADDR4_MASK :
            cmd == SIOCSIFDSTADDR_ ? NET_VIF_ADDR4_PEER : NET_VIF_ADDR4_BROADCAST, addr);
}

// SIOCSIFADDR and SIOCDIFADDR of an IPv6 socket, whose argument is another.
static int net_ns_if_set6(struct net_namespace *ns, int cmd, const void *arg) {
    struct {
        uint8_t addr[16];
        dword_t prefix;
        int_t index;
    } req;
    memcpy(&req, arg, sizeof(req));
    if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
        return _EPERM;
    if (req.prefix > 128)
        return _EINVAL;
    if (req.index == NET_NS_LO_INDEX) {
        static const uint8_t lo6[16] = {[15] = 1};
        if (memcmp(req.addr, lo6, 16) != 0)
            return cmd == SIOCSIFADDR_ ? _EINVAL : _EADDRNOTAVAIL;
        atomic_store(&ns->lo_addr6, cmd == SIOCSIFADDR_);
        return 0;
    }
    struct net_vif_info vif;
    if (net_vif_get(ns, req.index, NULL, &vif) != 0)
        return _ENODEV;
    struct net_vif_addr addr = {.v6 = true, .prefix = (uint8_t) req.prefix};
    memcpy(addr.addr, req.addr, 16);
    memcpy(addr.dst, req.addr, 16);
    return net_vif_address(ns, req.index, cmd == SIOCSIFADDR_, &addr, false);
}

// The interface ioctls for a socket of a private network namespace
// (kernel/net_ns.h): "lo", index 1, and the namespace's veth and dummy links
// (fs/net_vif.h). *handled is false for a command that is not one of them.
static int net_ns_if_ioctl(struct net_namespace *ns, int cmd, void *arg, bool *handled) {
    *handled = true;
    struct ifreq_ *ifreq = arg;
    struct net_vif_info vifs[NET_NS_MAX_VIFS];
    if (cmd == SIOCGIFCONF_) {
        bool is_64bit = task_is_64bit(current);
        struct guest_ifconf32_ *ifconf32 = arg;
        struct guest_ifconf64_ *ifconf64 = arg;
        int32_t guest_len = is_64bit ? ifconf64->guest_len : ifconf32->guest_len;
        guest_addr_t guest_buf = is_64bit ? ifconf64->guest_buf : ifconf32->guest_buf;
        size_t entry_size = is_64bit ? sizeof(struct guest_ifreq_addr64_) : sizeof(struct guest_ifreq_addr32_);
        // One entry an IPv4 address of an up link, as inet_gifconf makes them.
        int n = net_vif_list(ns, vifs, NET_NS_MAX_VIFS);
        if (n > NET_NS_MAX_VIFS)
            n = NET_NS_MAX_VIFS;
        size_t total = 0, used = 0;
        for (int pass = 0; pass < 2; pass++) {
            for (int i = -1; i < n; i++) {
                int count = i < 0 ? (atomic_load(&ns->lo_addr4) ? 1 : 0) : vifs[i].n_addrs;
                for (int j = 0; j < count; j++) {
                    if (i >= 0 && (vifs[i].addrs[j].v6 || !vifs[i].up))
                        continue;
                    if (pass == 0) {
                        total += entry_size;
                        continue;
                    }
                    if (guest_buf == 0 || guest_len <= 0 || used + entry_size > (size_t) guest_len)
                        continue;
                    struct guest_ifreq_addr64_ entry = {};
                    strcpy(entry.name, i < 0 ? "lo" : vifs[i].name);
                    entry.guest_addr.sin_family = AF_INET_;
                    if (i < 0)
                        entry.guest_addr.sin_addr = htonl(INADDR_LOOPBACK);
                    else
                        memcpy(&entry.guest_addr.sin_addr, vifs[i].addrs[j].addr, 4);
                    if (user_write(guest_buf + used, &entry, entry_size))
                        return _EFAULT;
                    used += entry_size;
                }
            }
        }
        int32_t result_len = guest_buf == 0 ? (int32_t) total : (int32_t) used;
        if (is_64bit)
            ifconf64->guest_len = result_len;
        else
            ifconf32->guest_len = result_len;
        return 0;
    }
    if (cmd == SIOCGIFNAME_) {
        int index = ifreq->ifr_ifru.ifindex;
        if (index != NET_NS_LO_INDEX && net_vif_get(ns, index, NULL, &vifs[0]) != 0)
            return _ENODEV;
        memset(ifreq->name, 0, sizeof(ifreq->name));
        strcpy(ifreq->name, index == NET_NS_LO_INDEX ? "lo" : vifs[0].name);
        return 0;
    }
    if (cmd != SIOCGIFINDEX_ && cmd != SIOCGIFFLAGS_ && cmd != SIOCSIFFLAGS_ && cmd != SIOCGIFTXQLEN_ && cmd != SIOCGIFMTU_ && cmd != SIOCSIFMTU_ &&
            cmd != SIOCGIFMETRIC_ && cmd != SIOCGIFHWADDR_ && cmd != SIOCGIFADDR_ &&
            cmd != SIOCGIFDSTADDR_ && cmd != SIOCGIFBRDADDR_ && cmd != SIOCGIFNETMASK_ && !net_ns_if_sets(cmd)) {
        *handled = false;
        return 0;
    }
    char name[IFNAMSIZ_ + 1] = "";
    memcpy(name, ifreq->name, IFNAMSIZ_);
    if (net_ns_if_sets(cmd))
        return net_ns_if_set(ns, cmd, name, ifreq);
    if (strcmp(name, "lo") != 0) {
        struct net_vif_info *vif = &vifs[0];
        if (net_vif_get(ns, 0, name, vif) != 0)
            return _ENODEV;
        switch (cmd) {
            case SIOCGIFINDEX_: ifreq->ifr_ifru.ifindex = vif->index; return 0;
            case SIOCGIFFLAGS_: {
                unsigned flags = net_vif_linux_flags(vif);
                if (vif->up)
                    flags |= IFF_UP_LINUX_;
                if (vif->lower_up)
                    flags |= IFF_RUNNING_LINUX_;
                ifreq->ifr_ifru.flags = (int16_t) flags;
                return 0;
            }
            case SIOCSIFFLAGS_: {
                if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
                    return _EPERM;
                struct net_vif_change change = {.up = (ifreq->ifr_ifru.flags & IFF_UP_LINUX_) != 0};
                return net_vif_change(ns, vif->index, &change);
            }
            case SIOCSIFMTU_: {
                if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
                    return _EPERM;
                if (ifreq->ifr_ifru.mtu <= 0)
                    return _EINVAL;
                struct net_vif_change change = {.up = -1, .mtu = (unsigned) ifreq->ifr_ifru.mtu};
                return net_vif_change(ns, vif->index, &change);
            }
            case SIOCGIFTXQLEN_: ifreq->ifr_ifru.qlen = (int) vif->qlen; return 0;
            case SIOCGIFMTU_: ifreq->ifr_ifru.mtu = (int) vif->mtu; return 0;
            case SIOCGIFMETRIC_: ifreq->ifr_ifru.metric = 0; return 0;
            case SIOCGIFHWADDR_:
                memset(&ifreq->ifr_ifru, 0, sizeof(ifreq->ifr_ifru));
                ifreq->ifr_ifru.addr.family = vif->ether ? ARPHRD_ETHER_ : ARPHRD_NONE_;
                memcpy(ifreq->ifr_ifru.addr.data, vif->mac, 6);
                return 0;
        }
        // Its first IPv4 address (the primary, as devinet_ioctl finds it).
        const struct net_vif_addr *addr = NULL;
        for (int i = 0; i < vif->n_addrs && addr == NULL; i++)
            if (!vif->addrs[i].v6)
                addr = &vif->addrs[i];
        if (addr == NULL)
            return _EADDRNOTAVAIL;
        uint32_t mask = addr->prefix == 0 ? 0 : htonl(0xffffffffu << (32 - addr->prefix));
        struct sockaddr_in_ *in = (struct sockaddr_in_ *) &ifreq->ifr_ifru.addr;
        memset(&ifreq->ifr_ifru, 0, sizeof(ifreq->ifr_ifru));
        in->sin_family = AF_INET_;
        if (cmd == SIOCGIFNETMASK_)
            in->sin_addr = mask;
        else
            memcpy(&in->sin_addr, cmd == SIOCGIFBRDADDR_ ? addr->broadcast :
                   cmd == SIOCGIFDSTADDR_ ? addr->dst : addr->addr, 4);
        return 0;
    }
    switch (cmd) {
        case SIOCGIFINDEX_: ifreq->ifr_ifru.ifindex = NET_NS_LO_INDEX; return 0;
        case SIOCGIFFLAGS_: ifreq->ifr_ifru.flags = (int16_t) net_ns_lo_flags(ns); return 0;
        case SIOCSIFFLAGS_: {
            // `ip link set lo up` the old way (busybox, ifconfig): the same
            // as RTM_NEWLINK above, addresses included.
            if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
                return _EPERM;
            bool up = (ifreq->ifr_ifru.flags & IFF_UP_LINUX_) != 0;
            atomic_store(&ns->lo_up, up);
            if (up) {
                atomic_store(&ns->lo_addr4, true);
                atomic_store(&ns->lo_addr6, true);
            }
            return 0;
        }
        case SIOCSIFMTU_:
            // "lo" keeps the size it has.
            if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
                return _EPERM;
            return ifreq->ifr_ifru.mtu == 65536 ? 0 : _EINVAL;
        case SIOCGIFTXQLEN_: ifreq->ifr_ifru.qlen = 1000; return 0;
        case SIOCGIFMTU_: ifreq->ifr_ifru.mtu = 65536; return 0;
        case SIOCGIFMETRIC_: ifreq->ifr_ifru.metric = 0; return 0;
        case SIOCGIFHWADDR_:
            memset(&ifreq->ifr_ifru, 0, sizeof(ifreq->ifr_ifru));
            ifreq->ifr_ifru.addr.family = ARPHRD_LOOPBACK_;
            return 0;
    }
    // An address of "lo": the one it has, once it has it.
    if (!atomic_load(&ns->lo_addr4))
        return _EADDRNOTAVAIL;
    struct sockaddr_in_ *in = (struct sockaddr_in_ *) &ifreq->ifr_ifru.addr;
    memset(&ifreq->ifr_ifru, 0, sizeof(ifreq->ifr_ifru));
    in->sin_family = AF_INET_;
    in->sin_addr = cmd == SIOCGIFNETMASK_ ? htonl(0xff000000u) :
        cmd == SIOCGIFBRDADDR_ ? 0 : htonl(INADDR_LOOPBACK);
    return 0;
}

// In the initial namespace, is it about a link beside the host's interfaces?
static bool sock_ioctl_names_vif(struct fd *fd, int cmd, const void *arg) {
    if (!net_vif_any())
        return false;
    if (fd->socket.domain == AF_INET6_ && (cmd == SIOCSIFADDR_ || cmd == SIOCDIFADDR_)) {
        int32_t index;
        memcpy(&index, (const char *) arg + 20, sizeof(index));     // in6_ifreq
        return net_vif_get(NULL, index, NULL, NULL) == 0;
    }
    switch (cmd) {
        case SIOCGIFINDEX_: case SIOCGIFFLAGS_: case SIOCSIFFLAGS_: case SIOCGIFTXQLEN_: case SIOCGIFMTU_:
        case SIOCSIFMTU_: case SIOCGIFMETRIC_: case SIOCGIFHWADDR_: case SIOCGIFADDR_: case SIOCGIFDSTADDR_:
        case SIOCGIFBRDADDR_: case SIOCGIFNETMASK_:
            break;
        default:
            if (!net_ns_if_sets(cmd))
                return false;
    }
    char name[IFNAMSIZ_ + 1] = "";
    memcpy(name, ((const struct ifreq_ *) arg)->name, IFNAMSIZ_);
    return name[0] != '\0' && net_vif_get(NULL, 0, name, NULL) == 0;
}

// The old way to the ARP table, which a DHCP server tells of a client that is about to
// have an address and cannot be asked for it yet (dnsmasq). Of the host's interfaces
// nothing is known, and nothing can be told.
struct arpreq_ {
    struct sockaddr_in_ pa;
    struct sockaddr_ ha;
    int32_t flags;
    struct sockaddr_in_ netmask;
    char dev[IFNAMSIZ_];
};
_Static_assert(sizeof(struct arpreq_) == 68, "struct arpreq is the same on every guest");
#define ATF_COM_ 0x02
#define ATF_PERM_ 0x04
#define ATF_PUBL_ 0x08
#define ATF_NETMASK_ 0x20
#define ATF_DONTPUB_ 0x40

static int sock_arp_ioctl(struct net_namespace *ns, int cmd, struct arpreq_ *req) {
    if (cmd != SIOCGARP_ && !ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
        return _EPERM;
    if (req->pa.sin_family != AF_INET_)
        return _EPFNOSUPPORT;
    if (!(req->flags & ATF_PUBL_) && (req->flags & (ATF_NETMASK_ | ATF_DONTPUB_)))
        return _EINVAL;
    if (req->flags & ATF_PUBL_)
        return _EOPNOTSUPP;     // (To answer for somebody else.)
    char name[IFNAMSIZ_ + 1] = "";
    memcpy(name, req->dev, IFNAMSIZ_);
    struct net_vif_info vif = {0};
    uint8_t addr[16] = {0};
    memcpy(addr, &req->pa.sin_addr, 4);
    if (name[0] == '\0') {
        struct net_vif_way way;
        if (cmd == SIOCGARP_)
            return _ENODEV;
        int err = net_vif_way(ns, false, addr, NULL, &way);
        if (err < 0 && !way.host)
            return err;
        if (way.host || way.oif == 0 || net_vif_get(ns, way.oif, NULL, &vif) < 0)
            return cmd == SIOCSARP_ ? _EPERM : _ENXIO;
    } else if (net_vif_get(ns, 0, name, &vif) < 0) {
        if (ns != NULL ? strcmp(name, "lo") != 0 : net_vif_main_index(name) == 0)
            return _ENODEV;
        return cmd == SIOCSARP_ ? _EPERM : _ENXIO;
    }
    const uint16_t type = vif.ether ? ARPHRD_ETHER_ : ARPHRD_NONE_;
    if (cmd != SIOCGARP_ && (req->flags & ATF_COM_) && req->ha.family != 0 && req->ha.family != type)
        return _EINVAL;
    bool permanent = (req->flags & ATF_PERM_) != 0;
    uint8_t mac[6];
    memcpy(mac, req->ha.data, 6);
    int err = net_stack_arp(ns, vif.index, cmd == SIOCSARP_ ? NET_STACK_ARP_SET : cmd == SIOCDARP_ ? NET_STACK_ARP_DELETE : NET_STACK_ARP_GET,
            addr, mac, &permanent);
    if (err < 0 || cmd != SIOCGARP_)
        return err;
    memset(&req->ha, 0, sizeof(req->ha));
    req->ha.family = type;
    memcpy(req->ha.data, mac, 6);
    req->flags = ATF_COM_ | (permanent ? ATF_PERM_ : 0);
    return 0;
}

// brctl's: a bridge made or taken away by its name, and a link made a port of one or
// not by its number.
static int sock_bridge_ioctl(struct net_namespace *ns, int cmd, const struct ifreq_ *ifreq) {
    char name[IFNAMSIZ_ + 1] = "";
    memcpy(name, ifreq->name, IFNAMSIZ_ - 1);
    if (!ns_capable(ns != NULL ? ns->user_ns : NULL, CAP_NET_ADMIN_))
        return _EPERM;
    if (cmd == SIOCBRADDBR_) {
        const int err = name[0] == '\0' ? _EINVAL : net_vif_create(ns, NET_VIF_BRIDGE, name, NULL, NULL);
        return err < 0 ? err : 0;
    }
    struct net_vif_info bridge, port;
    const bool lo = strcmp(name, "lo") == 0;
    const bool found = !lo && net_vif_get(ns, 0, name, &bridge) == 0;
    const bool other = lo || (!found && ns == NULL && host_ifindex_by_name(name) != 0);
    if (cmd == SIOCBRDELBR_)
        return other ? _EPERM : !found ? _ENXIO : bridge.kind != NET_VIF_BRIDGE ? _EPERM : bridge.up ? _EBUSY :
            net_vif_delete(ns, bridge.index);
    if (!found)
        return other ? _EOPNOTSUPP : _ENODEV;
    if (bridge.kind != NET_VIF_BRIDGE)
        return _EOPNOTSUPP;
    if (net_vif_get(ns, ifreq->ifr_ifru.ifindex, NULL, &port) != 0 || ifreq->ifr_ifru.ifindex == 0)
        return _EINVAL;
    if (cmd == SIOCBRADDIF_ && port.master_index != 0)
        return _EBUSY;
    if (cmd == SIOCBRDELIF_ && port.master_index != bridge.index)
        return _EINVAL;
    return net_vif_change(ns, port.index, &(struct net_vif_change) {.up = -1, .set_master = true,
        .master = cmd == SIOCBRADDIF_ ? bridge.index : 0});
}

static int sock_ioctl(struct fd *fd, int cmd, void *arg) {
    if (cmd == SIOCBRADDBR_ || cmd == SIOCBRDELBR_ || cmd == SIOCBRADDIF_ || cmd == SIOCBRDELIF_)
        return sock_bridge_ioctl(fd->socket.net_ns, cmd, arg);
    if ((cmd == SIOCSARP_ || cmd == SIOCDARP_ || cmd == SIOCGARP_) && fd->socket.domain == AF_INET_)
        return sock_arp_ioctl(fd->socket.net_ns, cmd, arg);
    if (cmd == SIOCGSKNS_) {
        // Which network namespace the socket is of, whichever the caller is in.
        if (!ns_capable(fd->socket.net_ns != NULL ? fd->socket.net_ns->user_ns : NULL, CAP_NET_ADMIN_))
            return _EPERM;
        struct fd *ns = proc_net_ns_fd(fd->socket.net_ns);
        if (IS_ERR(ns))
            return PTR_ERR(ns);
        return f_install(ns, O_CLOEXEC_);
    }
    if (fd->socket.net_ns != NULL || sock_ioctl_names_vif(fd, cmd, arg)) {
        if (fd->socket.domain == AF_INET6_ && (cmd == SIOCSIFADDR_ || cmd == SIOCDIFADDR_))
            return net_ns_if_set6(fd->socket.net_ns, cmd, arg);
        bool handled;
        int err = net_ns_if_ioctl(fd->socket.net_ns, cmd, arg, &handled);
        if (handled)
            return err;
    }
    // The machine's interfaces are the host's, and not a guest's to set:
    // what this ioctl has always answered here.
    if (cmd == SIOCSIFFLAGS_ || cmd == SIOCSIFMTU_)
        return _ENOTTY;
    if (cmd == SIOCATMARK_) {
        // sockatmark(): is what is read next the urgent byte's place?
        *(dword_t *) arg = 0;
        if (fd->socket.domain == AF_LOCAL_)
            return fd->socket.type == SOCK_STREAM_ ? 0 : _EOPNOTSUPP;
        if (fd->real_fd < 0 || fd->socket.type != SOCK_STREAM_)
            return _ENOTTY;
        int at_mark = 0;
        if (ioctl(fd->real_fd, SIOCATMARK, &at_mark) < 0)
            return errno_map();
        *(dword_t *) arg = at_mark != 0;
        return 0;
    }
    if (cmd == SIOCOUTQNSD_) {
        // What TCP has queued and not sent yet, where SIOCOUTQ counts what was
        // sent and not acknowledged too. The host tells only the two together:
        // right once everything has gone, and no less than the truth before.
        if (fd->real_fd < 0 || fd->socket.type != SOCK_STREAM_ || fd->socket.domain == AF_LOCAL_)
            return _ENOTTY;
        cmd = SIOCOUTQ_;
    }
    if (cmd == SIOCGIFNAME_)
        return sock_ifreq_name_from_index(arg);
    if (cmd == SIOCGIFCONF_)
        return sock_ifconf(arg);
    if (cmd == SIOCGIFINDEX_)
        return sock_ifreq_index_from_name(arg);
    if (cmd == SIOCGIFFLAGS_)
        return sock_ifreq_flags_from_name(arg);
    if (cmd == SIOCGIFTXQLEN_)
        return sock_ifreq_txqlen_from_name(arg);
    if (cmd == SIOCGIFMTU_)
        return sock_ifreq_mtu_from_name(arg);
    if (cmd == SIOCGIFMETRIC_)
        return sock_ifreq_metric_from_name(arg);
    if (cmd == SIOCGIFHWADDR_)
        return sock_ifreq_hwaddr_from_name(arg);
    if (cmd == SIOCGIFADDR_)
        return sock_ifreq_addr_field_from_name(arg, SOCK_IFREQ_ADDR_);
    if (cmd == SIOCGIFDSTADDR_)
        return sock_ifreq_addr_field_from_name(arg, SOCK_IFREQ_DSTADDR_);
    if (cmd == SIOCGIFBRDADDR_)
        return sock_ifreq_addr_field_from_name(arg, SOCK_IFREQ_BRDADDR_);
    if (cmd == SIOCGIFNETMASK_)
        return sock_ifreq_addr_field_from_name(arg, SOCK_IFREQ_NETMASK_);
    if (fd->real_fd < 0) {
        if (cmd == FIONREAD_) {
            // SIOCINQ on a datagram socket is the size of the NEXT datagram,
            // not the whole backlog. Gated on the domain like every other
            // reader of these fields: other real_fd<0 kinds alias the union.
            dword_t queued = 0;
            if (fd->socket.domain == AF_NETLINK_) {
                lock(&fd->socket.netlink_reply_lock, 0);
                queued = (dword_t) (netlink_reply_datagram_end_locked(fd) -
                        fd->socket.netlink_reply_off);
                unlock(&fd->socket.netlink_reply_lock);
            }
            *(dword_t *) arg = queued;
        }
        else if (cmd == SIOCOUTQ_)
            // Emulated (netlink) sockets never queue outgoing bytes.
            *(dword_t *) arg = 0;
        else
            return _ENOTTY;
        return 0;
    }
    if (cmd == SIOCOUTQ_) {
        // Linux SIOCOUTQ: bytes still queued in the socket's send buffer.
        // dbus-broker calls this from socket_dispatch_write() whenever it has
        // pending output and treats ANY failure as fatal (error_origin ->
        // main-loop exit 1), so returning ENOTTY here killed the system bus
        // the first time a connection's output backed up -- which is exactly
        // what logind's session-scope creation traffic does on login.
#if defined(__APPLE__)
        int queued = 0;
        socklen_t len = sizeof(queued);
        if (getsockopt(fd->real_fd, SOL_SOCKET, SO_NWRITE, &queued, &len) < 0)
            return errno_map();
        *(dword_t *) arg = (dword_t) queued;
#else
        int queued = 0;
        if (ioctl(fd->real_fd, TIOCOUTQ, &queued) < 0)
            return errno_map();
        *(dword_t *) arg = (dword_t) queued;
#endif
        return 0;
    }
    if (cmd == SIOCGSTAMP_ || cmd == SIOCGSTAMPNS_) {
        // When the last packet that was read came.
        int64_t when[2];
        if (fd->socket.domain != PF_PACKET_)
            return _ENOTTY;
        const int err = packet_stamp(fd, when);
        if (err < 0)
            return err;
        if (cmd == SIOCGSTAMP_)
            when[1] /= 1000;
        if (task_is_64bit(current))
            memcpy(arg, when, sizeof(when));
        else
            memcpy(arg, (int32_t[]) {(int32_t) when[0], (int32_t) when[1]}, 8);
        return 0;
    }
    if (cmd == FIONREAD_ && fd->socket.domain == PF_PACKET_) {
        *(dword_t *) arg = packet_queued(fd);
        return 0;
    }
    if (cmd == FIONREAD_ && sock_is_unix_seqpacket(fd)) {
        int queued = unix_seqpacket_queued_bytes(fd);
        if (queued < 0)
            return errno_map();
        *(dword_t *) arg = (dword_t) queued;
        return 0;
    }
#if defined(__APPLE__)
    if (cmd == FIONREAD_ && fd->socket.type == SOCK_DGRAM_) {
        // The size of the next datagram, where the host's FIONREAD counts all
        // there are with their addresses.
        int next = 0;
        socklen_t len = sizeof(next);
        if (getsockopt(fd->real_fd, SOL_SOCKET, SO_NREAD, &next, &len) < 0)
            return errno_map();
        if (sock_is_unix_dgram(fd))
            next = next > (int) sizeof(struct unix_dgram_cred_hdr) ? next - (int) sizeof(struct unix_dgram_cred_hdr) : 0;
        *(dword_t *) arg = (dword_t) next;
        return 0;
    }
#endif
    return realfs_ioctl(fd, cmd, arg);
}

static ssize_t sock_ioctl_size(int cmd) {
    switch (cmd) {
        case SIOCGSTAMP_: case SIOCGSTAMPNS_:
            return task_is_64bit(current) ? 16 : 8;
        case SIOCSARP_: case SIOCDARP_: case SIOCGARP_:
            return sizeof(struct arpreq_);
        case SIOCGSKNS_:
            return 0;   // no argument; the answer is the returned descriptor
        case SIOCBRADDBR_: case SIOCBRDELBR_:
            return IFNAMSIZ_;
        case SIOCBRADDIF_: case SIOCBRDELIF_:
            return task_is_64bit(current) ? IFREQ_SIZE_64_ : IFREQ_SIZE_32_;
        case SIOCOUTQ_:
        case SIOCOUTQNSD_:
        case SIOCATMARK_:
            return sizeof(dword_t);
        case SIOCGIFNAME_:
        case SIOCGIFCONF_:
        case SIOCGIFINDEX_:
        case SIOCGIFFLAGS_:
        case SIOCSIFFLAGS_:
        case SIOCSIFADDR_:
        case SIOCDIFADDR_:
        case SIOCSIFNETMASK_:
        case SIOCSIFDSTADDR_:
        case SIOCSIFTXQLEN_:
        case SIOCSIFBRDADDR_:
        case SIOCSIFNAME_:
        case SIOCSIFHWADDR_:
        case SIOCGIFTXQLEN_:
        case SIOCGIFMTU_:
        case SIOCSIFMTU_:
        case SIOCGIFMETRIC_:
        case SIOCGIFHWADDR_:
        case SIOCGIFADDR_:
        case SIOCGIFDSTADDR_:
        case SIOCGIFBRDADDR_:
        case SIOCGIFNETMASK_:
            if (cmd != SIOCGIFCONF_)
                return task_is_64bit(current) ? IFREQ_SIZE_64_ : IFREQ_SIZE_32_;
            return task_is_64bit(current) ? sizeof(struct guest_ifconf64_) : sizeof(struct guest_ifconf32_);
        default:
            return realfs_ioctl_size(cmd);
    }
}

// Linux says how many descriptors wait to be received on a Unix socket.
static void sock_show_fdinfo(struct fd *fd, struct proc_data *buf) {
    if (fd->socket.domain != AF_LOCAL_)
        return;
    unsigned fds = 0;
    struct scm *scm;
    lock(&fd->lock, 0);
    list_for_each_entry(&fd->socket.unix_scm, scm, queue)
        fds += scm->num_fds;
    unlock(&fd->lock);
    proc_printf(buf, "scm_fds: %u\n", fds);
}

// Always open for both, as Linux's are, and the rest is the guest's own. The
// host's O_NONBLOCK is not: sys_accept4_common keeps listening sockets
// host-nonblocking forever so a guest accept can never wedge inside the host
// accept(), and socket_force_host_nonblock does it to any that is read or
// written. Nor is the host asked, since this is looked at by every call that
// finds nothing there.
static int sock_getflags(struct fd *fd) {
    return O_RDWR_ | (fd->flags & (O_APPEND_ | O_NONBLOCK_));
}

static int sock_setflags(struct fd *fd, dword_t flags) {
    if (fd->real_fd < 0) {
        fd->flags = (fd->flags & ~(O_APPEND_ | O_NONBLOCK_)) | (flags & (O_APPEND_ | O_NONBLOCK_));
        return 0;
    }
    return realfs_setflags(fd, flags);
}

static int sock_close(struct fd *fd) {
    udp_cork_free(fd);
    dgram_filter_free(fd);
    sockrestart_end_listen(fd);
    if (fd->socket.domain == AF_LOCAL_ && (fd->socket.listening || fd->socket.type == SOCK_DGRAM_))
        unix_listener_unregister(fd);
    if (fd->socket.domain == AF_NETLINK_) {
        netlink_notify_unregister(fd);
        netlink_reply_reset(fd);
    }
    if (fd->socket.domain == AF_INET_ && fd->socket.inet_nat_bound)
        inet_nat_remove_owner(fd);
    release_unix_names(fd);
    // Kill any unconsumed peer tokens BEFORE breaking peer links: a cookie
    // must never resolve to a freed fd, and unix_token_lock (taken first
    // here and by the consuming side across lookup+link) is what makes the
    // consume-vs-close race safe.
    if (fd->socket.domain == AF_LOCAL_)
        unix_token_unregister_sender(fd);
    lock(&peer_lock, 0);
    struct fd *peer = fd->socket.unix_peer;
    if (peer != NULL) {
        // Closed on what the other sent it, as unix_release_sock has it.
        int unread = 0;
        if (fd->socket.type != SOCK_DGRAM_ && fd->real_fd >= 0 && ioctl(fd->real_fd, FIONREAD, &unread) == 0 &&
                unread > 0)
            peer->socket.host_connect_error = ECONNRESET;
        peer->socket.unix_peer = NULL;
        peer->socket.unix_peer_known = true;
        peer->socket.unix_peer_name_len = fd->socket.unix_name_len;
        memcpy(peer->socket.unix_peer_name, fd->socket.unix_name, fd->socket.unix_name_len);
    }
    if (fd->socket.domain == AF_LOCAL_) {
        unix_groups_put(fd->socket.unix_groups);
        unix_groups_put(fd->socket.unix_peer_groups);
        fd->socket.unix_groups = fd->socket.unix_peer_groups = NULL;
    }
    unlock(&peer_lock);
    if (fd->socket.domain == AF_LOCAL_) {
        lock(&fd->lock, 0);
        struct scm *scm, *tmp;
        list_for_each_entry_safe(&fd->socket.unix_scm, scm, tmp, queue) {
            list_remove(&scm->queue);
            scm_free(scm);
        }
        unlock(&fd->lock);
    }
    net_stack_closing(fd);
    net_main_close(fd);
    net_emul_unpaired(fd, false);
    if (fd->socket.net_emul) {
        net_emul_unlisten(fd);
        net_emul_release(fd);
    }
    if (fd->socket.net_emul_icmp)
        net_emul_icmp_close(fd);
    sock_errq_close(fd);
    packet_close(fd);
    sock_mcast_free(fd);
    net_ns_release(fd->socket.net_ns);
    fd->socket.net_ns = NULL;
    sockopt_kept_free(fd);
    landlock_release(fd->socket.landlock);
    fd->socket.landlock = NULL;
    if (fd->real_fd < 0)
        return 0;
    if (sock_is_unix_seqpacket(fd)) {
        unix_seqpacket_discard_queue(fd);
    } else if (sock_is_unix_dgram(fd)) {
        unix_dgram_shut_over(fd);
        unix_dgram_discard_queue(fd);
    }
    const bool unix_dgram = sock_host_is_unix_dgram(fd);
    if (unix_dgram)
        host_unix_dgram_lock();
    const int err = realfs_close(fd);
    if (unix_dgram)
        host_unix_dgram_unlock();
    return err;
}

static int sock_mmap(struct fd *fd, struct mem *mem, page_t start, pages_t pages, off_t offset, int prot, int flags) {
    return fd->socket.domain == PF_PACKET_ ? packet_mmap(fd, mem, start, pages, offset, prot, flags) : _ENODEV;
}

const struct fd_ops socket_fdops = {
    .name = "socket",
    .read = sock_read,
    .write = sock_write,
    // See socket_intr_errno.
    .decides_restart = true,
    .close = sock_close,
    .poll = sock_poll,
    .mmap = sock_mmap,
    .show_fdinfo = sock_show_fdinfo,
    .getflags = sock_getflags,
    .setflags = sock_setflags,
    .ioctl_size = sock_ioctl_size,
    .ioctl = sock_ioctl,
};

#if (defined(__GNUC__) && __GNUC__ >= 8) || defined(__clang__)
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
#if defined(__clang__)
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif
static struct socket_call {
    syscall_t func;
    int args;
} socket_calls[] = {
    {NULL},
    {(syscall_t) sys_socket, 3},
    {(syscall_t) sys_bind, 3},
    {(syscall_t) sys_connect, 3},
    {(syscall_t) sys_listen, 2},
    {(syscall_t) sys_accept, 3},
    {(syscall_t) sys_getsockname, 3},
    {(syscall_t) sys_getpeername, 3},
    {(syscall_t) sys_socketpair, 4},
    {(syscall_t) sys_send, 4}, // send
    {(syscall_t) sys_recv, 4}, // recv
    {(syscall_t) sys_sendto, 6},
    {(syscall_t) sys_recvfrom, 6},
    {(syscall_t) sys_shutdown, 2},
    {(syscall_t) sys_setsockopt, 5},
    {(syscall_t) sys_getsockopt, 5},
    {(syscall_t) sys_sendmsg, 3},
    {(syscall_t) sys_recvmsg, 3},
    {(syscall_t) sys_accept4, 4},
    {(syscall_t) sys_recvmmsg, 5},
    {(syscall_t) sys_sendmmsg, 4},
};
// #define SYS_SOCKET    1        /* sys_socket(2)        */
// #define SYS_BIND    2        /* sys_bind(2)            */
// #define SYS_CONNECT    3        /* sys_connect(2)        */
// #define SYS_LISTEN    4        /* sys_listen(2)        */
// #define SYS_ACCEPT    5        /* sys_accept(2)        */
// #define SYS_GETSOCKNAME    6        /* sys_getsockname(2)        */
// #define SYS_GETPEERNAME    7        /* sys_getpeername(2)        */
// #define SYS_SOCKETPAIR    8        /* sys_socketpair(2)        */
// #define SYS_SEND    9        /* sys_send(2)            */
// #define SYS_RECV    10        /* sys_recv(2)            */
// #define SYS_SENDTO    11        /* sys_sendto(2)        */
// #define SYS_RECVFROM    12        /* sys_recvfrom(2)        */
// #define SYS_SHUTDOWN    13        /* sys_shutdown(2)        */
// #define SYS_SETSOCKOPT    14        /* sys_setsockopt(2)        */
// #define SYS_GETSOCKOPT    15        /* sys_getsockopt(2)        */
// #define SYS_SENDMSG    16        /* sys_sendmsg(2)        */
// #define SYS_RECVMSG    17        /* sys_recvmsg(2)        */
// #define SYS_ACCEPT4    18        /* sys_accept4(2)        */
// #define SYS_RECVMMSG    19        /* sys_recvmmsg(2)        */
// #define SYS_SENDMMSG    20        /* sys_sendmmsg(2)        */

int_t sys_socketcall_guest(dword_t call_num, guest_addr_t args_addr) {
    STRACE("%d ", call_num);
    if (call_num < 1 || call_num >= sizeof(socket_calls)/sizeof(socket_calls[0]))
        return _EINVAL;
    struct socket_call call = socket_calls[call_num];
    if (call.func == NULL) {
        FIXME("socketcall %d (%s:%d)", call_num, current->comm, current->pid);
        return _ENOSYS;
    }

    dword_t args[6];
    if (user_read(args_addr, args, sizeof(dword_t) * call.args))
        return _EFAULT;
    int_t result = call.func(args[0], args[1], args[2], args[3], args[4], args[5]);
    return result;
}

int_t sys_socketcall(dword_t call_num, addr_t args_addr) {
    return sys_socketcall_guest(call_num, args_addr);
}

// ------------------------------------------------- checkpoint save/restore
//
