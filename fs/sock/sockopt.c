#include "fs/sock/filter.h"
#include "fs/sock/sock_internal.h"

void sock_init_emulation_defaults(struct fd *fd) {
    strcpy(fd->socket.tcp_congestion, sysctl_tcp_congestion());
    // Linux's net.core.rmem_default/wmem_default default.
    // SO_INCOMING_CPU is -1 until a packet arrives, which for AOK is always.
    fd->socket.so_incoming_cpu = (dword_t) -1;
    // Linux's default: no peek offset.
    fd->socket.so_peek_off = (dword_t) -1;
    fd->socket.netlink_rcvbuf = 212992;
    fd->socket.netlink_sndbuf = 212992;
    lock_init(&fd->socket.netlink_reply_lock, "netlink_reply\0");
    cond_init(&fd->socket.netlink_reply_cond);
    fd->socket.netlink_notify_registered = false;
}

// SO_RCVTIMEO/SO_SNDTIMEO on a fake netlink socket, which has no host fd to
// hold them. They were accepted and thrown away, and read back as EBADF, so a
// receive timeout could never end a wait. Parsed as Linux's sock_set_timeout
// does, measured on Linux 6.12 (HZ 250), i386 and x86_64:
//   - the _OLD options take the ABI's struct timeval (8 bytes on i386), the
//     _NEW ones (66, 67) a 64-bit one on every ABI; a short optlen is EINVAL
//   - a microsecond field outside [0, 1000000) is EDOM
//   - zero is no timeout, and so is MAX_SCHEDULE_TIMEOUT / HZ - 1 seconds or
//     more
//   - a negative second count is a timeout of zero jiffies: the socket never
//     waits, and the option reads back as zero
// Linux rounds what it reads back up to whole jiffies; this does not.
#define NETLINK_TIMEO_FOREVER_SEC (INT64_MAX / 250 - 1)

static int netlink_timeo_set(struct fd *sock, dword_t option, const char *value,
        dword_t value_len, enum guest_abi abi) {
    bool old = option == SO_RCVTIMEO_OLD_ || option == SO_SNDTIMEO_OLD_;
    int64_t sec, usec;
    if (old && abi == GUEST_ABI_I386) {
        int32_t tv[2];
        if (value_len < sizeof(tv))
            return _EINVAL;
        memcpy(tv, value, sizeof(tv));
        sec = tv[0];
        usec = tv[1];
    } else {
        int64_t tv[2];
        if (value_len < sizeof(tv))
            return _EINVAL;
        memcpy(tv, value, sizeof(tv));
        sec = tv[0];
        usec = tv[1];
    }
    if (usec < 0 || usec >= 1000000)
        return _EDOM;
    struct timespec timeo = {0};
    bool set = false;
    if (sec < 0) {
        set = true;
    } else if ((sec != 0 || usec != 0) && sec < NETLINK_TIMEO_FOREVER_SEC) {
        timeo.tv_sec = (time_t) sec;
        timeo.tv_nsec = (long) usec * 1000;
        set = true;
    }
    // Under the lock a receive reads them with, so it never sees half of one.
    lock(&sock->socket.netlink_reply_lock, 0);
    if (option == SO_RCVTIMEO_OLD_ || option == SO_RCVTIMEO_) {
        sock->socket.netlink_rcvtimeo = timeo;
        sock->socket.netlink_rcvtimeo_set = set;
    } else {
        sock->socket.netlink_sndtimeo = timeo;
        sock->socket.netlink_sndtimeo_set = set;
    }
    unlock(&sock->socket.netlink_reply_lock);
    return 0;
}

// SO_BINDTODEVICE on any socket but a private namespace's (above).
static int setsockopt_bindtodevice(struct fd *sock, char *value, dword_t value_len) {
    char name[sizeof(sock->socket.so_bindtodevice)];
    size_t copy = value_len < sizeof(name) - 1 ? value_len : sizeof(name) - 1;
    memcpy(name, value, copy);
    name[copy] = '\0';

    unsigned index = 0;
    if (name[0] != '\0') {
        index = net_vif_main_index(name);
        // A name that matches no interface is ENODEV, not EINVAL: the
        // request was well formed, the device just is not there.
        if (index == 0)
            return _ENODEV;
    }
    // A fake socket (netlink, the devlog sink) has no host fd and nothing
    // to bind; the name is still recorded so the get reports it.
    // Nor has the host the link of a tun, whose traffic is not its own
    // (fs/sock/net_main.c).
    if (index != 0 && net_vif_get(NULL, (int) index, NULL, NULL) == 0)
        index = 0;
    if (sock->real_fd >= 0 &&
            (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_)) {
#if defined(IP_BOUND_IF) && defined(IPV6_BOUND_IF)
        // Darwin: bind by interface INDEX.
        int host_opt = sock->socket.domain == AF_INET6_ ? IPV6_BOUND_IF : IP_BOUND_IF;
        int host_level = sock->socket.domain == AF_INET6_ ? IPPROTO_IPV6 : IPPROTO_IP;
        int idx = (int) index;
        if (setsockopt(sock->real_fd, host_level, host_opt, &idx, sizeof(idx)) < 0)
            return errno_map();
#elif defined(SO_BINDTODEVICE)
        // Building on Linux, where the host has the real thing and takes
        // the NAME. Binding to a device is privileged there, and a guest
        // that is not privileged on the host should not fail for that
        // reason alone -- the name is recorded either way, which is what
        // the guest can observe.
        (void) setsockopt(sock->real_fd, SOL_SOCKET, SO_BINDTODEVICE,
                          name, (socklen_t) strlen(name));
#else
        (void) index;
#endif
    }
    strcpy(sock->socket.so_bindtodevice, name);
    return 0;
}

// A capability over the network namespace `sock` is in.
static bool sock_net_capable(struct fd *sock, unsigned cap) {
    return ns_capable(sock->socket.net_ns != NULL ? sock->socket.net_ns->user_ns : NULL, cap);
}

// The SOL_SOCKET options Darwin has no knob for, remembered (see the caller).
static int setsockopt_kept_socket(struct fd *sock, dword_t option, char *value, dword_t value_len) {
    if (value_len < sizeof(dword_t))
        return _EINVAL;
    dword_t v = *(dword_t *) value;
    switch (option) {
        case SO_PRIORITY_:
            // Linux: 0..6 unprivileged, above that needs CAP_NET_RAW or
            // CAP_NET_ADMIN over the socket's network namespace.
            if (v > 6 && !sock_net_capable(sock, CAP_NET_RAW_) &&
                    !sock_net_capable(sock, CAP_NET_ADMIN_))
                return _EPERM;
            sock->socket.so_priority = v;
            break;
        case SO_MARK_:
            // The same two for a routing mark, and EPERM is what a caller
            // checks for -- never EINVAL.
            if (!sock_net_capable(sock, CAP_NET_RAW_) && !sock_net_capable(sock, CAP_NET_ADMIN_))
                return _EPERM;
            sock->socket.so_mark = v;
            break;
        case SO_BUSY_POLL_:
            if (!current_capable(CAP_NET_ADMIN_) && v != 0)
                return _EPERM;
            sock->socket.so_busy_poll = v;
            break;
        case SO_PREFER_BUSY_POLL_:
            if (!current_capable(CAP_NET_ADMIN_) && v != 0)
                return _EPERM;
            sock->socket.so_prefer_busy_poll = v != 0;
            break;
        case SO_BUSY_POLL_BUDGET_:
            // (Linux can be asked to set this one and not to say it.)
            if (v > sock->socket.so_busy_poll_budget && (int_t) v > 0 && !current_capable(CAP_NET_ADMIN_))
                return _EPERM;
            if (v > 0xffff)
                return _EINVAL;
            sock->socket.so_busy_poll_budget = v;
            break;
        case SO_NO_CHECK_: sock->socket.so_no_check = v != 0; break;
        case SO_INCOMING_CPU_: sock->socket.so_incoming_cpu = v; break;
    }
    return 0;
}

// SO_ZEROCOPY and SO_TIMESTAMPING, refused when on (see the caller).
static int setsockopt_promised_later(char *value, dword_t value_len) {
    if (value_len < sizeof(dword_t))
        return _EINVAL;
    dword_t v = *(dword_t *) value;
    return v == 0 ? 0 : _EOPNOTSUPP;
}

// SO_PEEK_OFF: where a peek starts, which each peek moves on and each read moves
// back. On a stream, that is: of datagrams Darwin shows only the first, so an
// offset that would pass it is refused, with what Linux has for a family that has
// no such thing.
static int setsockopt_peek_off(struct fd *sock, char *value, dword_t value_len) {
    if (value_len < sizeof(dword_t))
        return _EINVAL;
    dword_t v = *(dword_t *) value;
    if ((int32_t) v >= 0 && (sock->socket.type != SOCK_STREAM_ || sock->real_fd < 0))
        return _EOPNOTSUPP;
    __atomic_store_n(&sock->socket.so_peek_off, v, __ATOMIC_RELAXED);
    return 0;
}

// SO_RCVBUF, SO_SNDBUF and their FORCE forms on a socket with a host fd (see the caller).
static int setsockopt_buffer_size(struct fd *sock, dword_t option, char *value, dword_t value_len) {
    if (value_len < sizeof(dword_t))
        return _EINVAL;
    bool force = option == SO_RCVBUFFORCE_ || option == SO_SNDBUFFORCE_;
    bool rcv = option == SO_RCVBUF_ || option == SO_RCVBUFFORCE_;
    if (force && !current_capable(CAP_NET_ADMIN_))
        return _EPERM;
    uint32_t v = *(dword_t *) value;
    if (v > (uint32_t) INT32_MAX / 2)
        v = (uint32_t) INT32_MAX / 2;
    if (!force && v > SOCK_MEM_MAX)
        v = SOCK_MEM_MAX;
    uint32_t doubled = v * 2;
    uint32_t floor = rcv ? SOCK_MIN_RCVBUF : SOCK_MIN_SNDBUF;
    if (doubled < floor)
        doubled = floor;
    // Best-effort on the host; its own clamps are its business, and a
    // rejection must not fail a call Linux always accepts.
    //
    // Except under a SEQPACKET socket, whose host buffers must hold the
    // largest message the guest may send, for that message to go out
    // whole (unix_seqpacket_sendmsg): they grow with the guest's number
    // and never shrink below their start, and the guest's number is
    // what limits a message (unix_seqpacket_max_msg).
    if (sock_is_unix_seqpacket(sock)) {
        int want = (int) doubled + (int) sizeof(struct unix_seqpacket_hdr);
        if (want > sock->socket.seqpacket_host_buf)
            unix_seqpacket_host_buffers(sock, want);
    } else if (sock->socket.domain == AF_LOCAL_) {
        // Linux holds a sender to its own SO_SNDBUF, and SO_RCVBUF does nothing.
        if (!rcv)
            unix_host_buffers(sock, doubled);
    } else {
        int host_val = (int) (v == 0 ? floor / 2 : v);
        if (!rcv && sock_is_udp(sock))
            host_val = udp_host_sndbuf(host_val);
        (void) setsockopt(sock->real_fd, SOL_SOCKET,
                          rcv ? SO_RCVBUF : SO_SNDBUF, &host_val, sizeof(host_val));
    }
    if (rcv) {
        sock->socket.so_rcvbuf = doubled;
        sock->socket.so_rcvbuf_set = true;
    } else {
        sock->socket.so_sndbuf = doubled;
        sock->socket.so_sndbuf_set = true;
    }
    return 0;
}

// The TCP options Darwin has no knob for, remembered.
static int setsockopt_kept_tcp(struct fd *sock, dword_t option, char *value, dword_t value_len) {
    if (value_len < sizeof(dword_t))
        return _EINVAL;
    dword_t v = *(dword_t *) value;
    switch (option) {
        case TCP_SYNCNT_:
            // Linux: 1..MAXSYNRETRIES(127), anything else EINVAL.
            if (v == 0 || v > 127) return _EINVAL;
            sock->socket.tcp_syncnt = v; break;
        case TCP_LINGER2_: sock->socket.tcp_linger2 = v; break;
        case TCP_WINDOW_CLAMP_: sock->socket.tcp_window_clamp = v; break;
        case TCP_USER_TIMEOUT_:
            if ((int_t) v < 0) return _EINVAL;
            sock->socket.tcp_user_timeout = v; break;
        case TCP_QUICKACK_:
            sock->socket.tcp_quickack = v != 0;
            sock->socket.tcp_quickack_set = true;
            break;
    }
    return 0;
}

// SOL_NETLINK on a netlink socket AOK answers itself (no host fd).
static int setsockopt_netlink_level(struct fd *sock, dword_t option, char *value, dword_t value_len) {
    if (option == NETLINK_ADD_MEMBERSHIP_ || option == NETLINK_DROP_MEMBERSHIP_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        dword_t group = *(dword_t *) value;
        if (group == 0 || group > 32)
            return _EINVAL;
        uint32_t bit = 1u << (group - 1);
        if (option == NETLINK_ADD_MEMBERSHIP_)
            sock->socket.netlink_groups |= bit;
        else
            sock->socket.netlink_groups &= ~bit;
        return 0;
    }
    if (option == NETLINK_NO_ENOBUFS_) {
        // A reader that would rather lose messages quietly than be told:
        // the queue is bounded all the same.
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        bool enabled = (*(dword_t *) value) != 0;
        lock(&sock->socket.netlink_reply_lock, 0);
        sock->socket.netlink_no_enobufs = enabled;
        if (enabled)
            sock->socket.netlink_congested = false;
        unlock(&sock->socket.netlink_reply_lock);
        return 0;
    }
    if (option == NETLINK_CAP_ACK_ || option == NETLINK_EXT_ACK_ || option == NETLINK_GET_STRICT_CHK_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        bool enabled = (*(dword_t *) value) != 0;
        if (option == NETLINK_CAP_ACK_)
            sock->socket.netlink_cap_ack = enabled;
        else if (option == NETLINK_EXT_ACK_)
            sock->socket.netlink_ext_ack = enabled;
        else
            sock->socket.netlink_get_strict_chk = enabled;
        return 0;
    }
    return _ENOPROTOOPT;
}

// The options of IPv4 that are a number, which Linux takes in a byte as well.
static bool ip_option_takes_byte(dword_t option, dword_t len) {
    switch (option) {
        case 1: case 2: case 3: case 5: case 6: case 7: case 8: case 10: case 11: case 12: case 13:
        case 18: case 20: case 22: case 23: case 24: case 26:
            return true;
        case 15: case 19: case 21: case 33: case 34: case 49:
            return len != 0;
    }
    return false;
}

// Is a stream socket finished in both directions? The host then refuses its
// options, every one, with EINVAL; Linux goes on taking them.
static bool sock_is_finished(struct fd *sock) {
    if (sock->socket.net_emul_pair != 0)
        return true;    // (its values are not the host's to judge)
    if (sock->socket.type != SOCK_STREAM_ || (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_))
        return false;
    struct pollfd read_side = {.fd = sock->real_fd, .events = POLLIN};
    return host_poll_now(&read_side) && (read_side.revents & POLLHUP) &&
        ((atomic_load(&sock->socket.shut) & 2) || send(sock->real_fd, "", 0, MSG_DONTWAIT) < 0);
}

// Linux sends what TCP holds back when it is told to hold back no more: when
// TCP_CORK is taken off, and when TCP_NODELAY is set, corked or not. Darwin only
// notes it, and what was held stays until something else is sent or five seconds
// have passed. nginx with tcp_nopush does this for every answer, and each file came
// with its last part five seconds late. Sending nothing at all makes it look.
static void tcp_send_held(struct fd *sock) {
#if defined(__APPLE__)
    int corked = 0, off = 0;
    socklen_t len = sizeof(corked);
    if (getsockopt(sock->real_fd, IPPROTO_TCP, TCP_NOPUSH, &corked, &len) < 0)
        return;
    if (corked)
        (void) setsockopt(sock->real_fd, IPPROTO_TCP, TCP_NOPUSH, &off, sizeof(off));
    int err = send(sock->real_fd, "", 0, MSG_DONTWAIT) < 0 ? errno : 0;
    if (corked)
        (void) setsockopt(sock->real_fd, IPPROTO_TCP, TCP_NOPUSH, &corked, sizeof(corked));
    // An error of the connection's is the program's to hear of, and this took it.
    if (err != 0 && err != ENOTCONN && err != EPIPE && err != EAGAIN && err != EINVAL &&
            sock->socket.host_connect_error == 0)
        sock->socket.host_connect_error = err;
#else
    (void) sock;
#endif
}

static bool sock_runs_filter(const struct fd *sock) {
    return sock_is_udp(sock) || sock_is_icmp(sock);
}

// SO_ATTACH_FILTER and SO_DETACH_FILTER. A packet socket's and a UDP or ICMP one's are
// run (fs/sock/packet.c, fs/sock/udp.c). The one filter of a TCP socket lets nothing in ("ret 0"): Docker 28 and later holds a published port shut with
// it, from the moment it has the port to the moment the container can answer. The
// host cannot be told to drop packets, so a connection that comes meanwhile waits at the
// host, where on Linux it would try again until it is let in, and is there when the
// filter goes. Another program is still refused.
static int setsockopt_filter(struct fd *sock, dword_t option, const char *value, dword_t value_len,
        enum guest_abi abi) {
    int64_t locked = 0, attached = 0;
    (void) sockopt_kept_value(sock, SOL_SOCKET_, SO_LOCK_FILTER_, &locked);
    (void) sockopt_kept_value(sock, SOL_SOCKET_, SO_ATTACH_FILTER_, &attached);
    if (option == SO_DETACH_FILTER_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        if (locked)
            return _EPERM;
        if (sock->socket.domain == PF_PACKET_)
            return packet_filter_set(sock, NULL, 0);
        if (sock_runs_filter(sock))
            return dgram_filter_set(sock, NULL, 0);
        if (!attached)
            return _ENOENT;
        return sockopt_keep(sock, SOL_SOCKET_, SO_ATTACH_FILTER_, 0);
    }
    // struct sock_fprog: a count, and where the instructions are.
    uint16_t count;
    guest_addr_t where;
    if (guest_abi_is_64bit(abi)) {
        struct { uint16_t len, pad[3]; uint64_t filter; } prog;
        if (value_len != sizeof(prog))
            return _EINVAL;
        memcpy(&prog, value, sizeof(prog));
        count = prog.len;
        where = (guest_addr_t) prog.filter;
    } else {
        struct { uint16_t len, pad; uint32_t filter; } prog;
        if (value_len != sizeof(prog))
            return _EINVAL;
        memcpy(&prog, value, sizeof(prog));
        count = prog.len;
        where = prog.filter;
    }
    if (locked)
        return _EPERM;
    if (count == 0 || count > 4096 || where == 0)
        return _EINVAL;
    if (sock->socket.domain == PF_PACKET_ || sock_runs_filter(sock)) {
        struct sock_filter_op *ops = calloc(count, sizeof(*ops));
        int err = ops == NULL ? _ENOMEM : user_read(where, ops, count * sizeof(*ops)) ? _EFAULT : sock_filter_check(ops, count);
        if (err < 0)
            free(ops);
        return err < 0 ? err : sock_runs_filter(sock) ? dgram_filter_set(sock, ops, count) : packet_filter_set(sock, ops, count);
    }
    struct { uint16_t code; uint8_t jt, jf; uint32_t k; } first;
    if (user_read(where, &first, sizeof(first)))
        return _EFAULT;
    const uint16_t ret_k = 0x06;
    if (count == 1 && first.code != ret_k && first.code != (0x06 | 0x10))
        return _EINVAL;     // (the last one has to return)
    if (count != 1 || first.code != ret_k || first.k != 0)
        return _ENOPROTOOPT;
    return sockopt_keep(sock, SOL_SOCKET_, SO_ATTACH_FILTER_, 1);
}

static bool sock_takes_filter(const struct fd *sock) {
    return (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) &&
        (sock->socket.type == SOCK_STREAM_ || sock_runs_filter(sock));
}

// What a connection has of the listener it was accepted from: on Linux all that was set
// there, whose socket it is a copy of (but for SO_PRIORITY). The host's has less.
void sockopt_inherit(struct fd *from, struct fd *to) {
    sockopt_kept_inherit(from, to);
    if (from->socket.domain != AF_INET_ && from->socket.domain != AF_INET6_)
        return;
    static const struct { int level, option; } host[] = {
        {SOL_SOCKET, SO_RCVTIMEO}, {SOL_SOCKET, SO_SNDTIMEO}, {IPPROTO_IP, IP_RECVTOS},
#if defined(__APPLE__)
        {IPPROTO_TCP, TCP_KEEPALIVE},
#endif
    };
    for (size_t i = 0; i < sizeof(host) / sizeof(host[0]); i++) {
        char value[sizeof(struct timeval)], is[sizeof(value)];
        socklen_t len = sizeof(value), is_len = sizeof(is);
        if (getsockopt(from->real_fd, host[i].level, host[i].option, value, &len) == 0 &&
                getsockopt(to->real_fd, host[i].level, host[i].option, is, &is_len) == 0 &&
                (len != is_len || memcmp(value, is, len) != 0))
            (void) setsockopt(to->real_fd, host[i].level, host[i].option, value, len);
    }
    to->socket.so_rcvbuf = from->socket.so_rcvbuf;
    to->socket.so_rcvbuf_set = from->socket.so_rcvbuf_set;
    to->socket.so_sndbuf = from->socket.so_sndbuf;
    to->socket.so_sndbuf_set = from->socket.so_sndbuf_set;
    to->socket.so_mark = from->socket.so_mark;
    to->socket.so_busy_poll = from->socket.so_busy_poll;
    to->socket.so_prefer_busy_poll = from->socket.so_prefer_busy_poll;
    to->socket.tcp_syncnt = from->socket.tcp_syncnt;
    to->socket.tcp_linger2 = from->socket.tcp_linger2;
    to->socket.tcp_window_clamp = from->socket.tcp_window_clamp;
    to->socket.tcp_user_timeout = from->socket.tcp_user_timeout;
    memcpy(to->socket.tcp_congestion, from->socket.tcp_congestion, sizeof(to->socket.tcp_congestion));
    to->socket.ip_recverr = from->socket.ip_recverr;
    to->socket.ipv6_recverr = from->socket.ipv6_recverr;
}

// A private network's socket is none of the host's TCP or UDP ones, which would know these.
// They change nothing on a way that loses and delays nothing, and are remembered.
static const struct emul_option {
    dword_t level, option;
    int32_t def, lo, hi;        // hi 0: on or off
} emul_options[] = {
    {IPPROTO_TCP, TCP_NODELAY_, 0, 0, 0}, {IPPROTO_TCP, TCP_CORK_, 0, 0, 0},
    {IPPROTO_TCP, TCP_KEEPIDLE_, 7200, 1, 32767}, {IPPROTO_TCP, TCP_KEEPINTVL_, 75, 1, 32767},
    {IPPROTO_TCP, TCP_KEEPCNT_, 9, 1, 127},
    {IPPROTO_IPV6, IPV6_UNICAST_HOPS_, 64, 0, 255}, {IPPROTO_IPV6, IPV6_TCLASS_, 0, 0, 255},
    {IPPROTO_IPV6, IPV6_RECVTCLASS_, 0, 0, 0}, {IPPROTO_IPV6, IPV6_RECVPKTINFO_, 0, 0, 0},
    {IPPROTO_IPV6, IPV6_RECVHOPLIMIT_, 0, 0, 0},
};

static const struct emul_option *emul_option(dword_t level, dword_t option) {
    for (size_t i = 0; i < sizeof(emul_options) / sizeof(emul_options[0]); i++)
        if (emul_options[i].level == level && emul_options[i].option == option)
            return &emul_options[i];
    return NULL;
}

// And those AOK keeps for every socket, below.
static bool option_is_kept_for_all(dword_t level, dword_t option) {
    if (level == IPPROTO_TCP)
        return option == TCP_SYNCNT_ || option == TCP_LINGER2_ || option == TCP_WINDOW_CLAMP_ ||
            option == TCP_USER_TIMEOUT_ || option == TCP_QUICKACK_ || option == TCP_FASTOPEN_ ||
            option == TCP_DEFER_ACCEPT_ || option == TCP_CONGESTION_ || option == TCP_MAXSEG_;
    return level == IPPROTO_IP ? option == IP_RECVERR_ || option == IP_RETOPTS_ :
        level == IPPROTO_IPV6 && option == IPV6_RECVERR_;
}

static int emul_option_set(struct fd *sock, dword_t level, dword_t option, const char *value, dword_t value_len) {
    const struct emul_option *known = emul_option(level, option);
    if (known == NULL)
        return sock_opt_to_real(option, level) <= 0 ? _ENOPROTOOPT : 0;
    int32_t v;
    if (value_len < sizeof(v))
        return _EINVAL;
    memcpy(&v, value, sizeof(v));
    if (known->hi == 0)
        v = v != 0;
    else if (v == -1 && level == IPPROTO_IPV6)
        v = known->def;
    else if (v < known->lo || v > known->hi)
        return _EINVAL;
    return sockopt_keep(sock, level, option, v);
}

static int_t sys_setsockopt_guest_abi(fd_t sock_fd, dword_t level, dword_t option,
        guest_addr_t value_addr, dword_t value_len, enum guest_abi abi) {
    STRACE("setsockopt(%d, %d, %d, %#llx, %d)", sock_fd, level, option,
            (unsigned long long) value_addr, value_len);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    // value_len is the guest's raw setsockopt(2) optlen argument -- entirely
    // guest-controlled, with no upper bound of its own. No real socket option
    // is anywhere close to this size; reject before the VLA below turns an
    // absurd optlen (observed: 0xffffffff from a stress-ng fuzz) into an
    // unbounded stack allocation that blows through the guard page and
    // crashes the whole process.
    if (value_len > 4096)
        return _EINVAL;
    char value[value_len < sizeof(int32_t) ? sizeof(int32_t) : value_len];
    if (user_read(value_addr, value, value_len))
        return _EFAULT;
    if (level == IPPROTO_IP && value_len < sizeof(int32_t) && ip_option_takes_byte(option, value_len)) {
        // One byte will do, and so, of most, will none.
        const int32_t whole = value_len == 0 ? 0 : (unsigned char) value[0];
        memcpy(value, &whole, sizeof(whole));
        value_len = sizeof(whole);
    } else if (level == IPPROTO_IP && value_len == 0 && ip_option_takes_byte(option, 1)) {
        return _EINVAL;
    }

    if (level == SOL_PACKET_ && sock->socket.domain == PF_PACKET_)
        return packet_option_set(sock, option, value, value_len);
    if (level == SOL_SOCKET_ && (option == SO_ATTACH_FILTER_ || option == SO_DETACH_FILTER_) &&
            (sock->socket.domain == PF_PACKET_ || sock_takes_filter(sock)))
        return setsockopt_filter(sock, option, value, value_len, abi);

    int table_err;
    if (sockopt_table_set(sock, level, option, value, value_len, &table_err))
        return table_err;

    if (level == IPPROTO_ICMPV6 && option == ICMP6_FILTER_) {
        if (value_len != sizeof(sock->socket.icmp6_filter))
            return _EINVAL;
        if (sock->socket.type != SOCK_RAW_ || sock->socket.protocol != IPPROTO_ICMPV6)
            return _ENOPROTOOPT;
        memcpy(sock->socket.icmp6_filter, value, sizeof(sock->socket.icmp6_filter));
        sock->socket.icmp6_filter_valid = true;
        return 0;
    }
    if (level == IPPROTO_IP && option == IP_RECVERR_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        sock->socket.ip_recverr = (*(dword_t *) value) != 0;
        sock_errq_option(sock);
        return 0;
    }
    if (level == IPPROTO_IPV6 && option == IPV6_RECVERR_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        sock->socket.ipv6_recverr = (*(dword_t *) value) != 0;
        sock_errq_option(sock);
        return 0;
    }
    if (level == IPPROTO_IP && option == IP_RETOPTS_) {
        // Linux ping probes this on IPv4 sockets. Darwin raw sockets do not
        // provide a compatible implementation, and the option is not required
        // for basic echo functionality -- but the flag itself has to survive a
        // set/get round trip. It was accepted and thrown away, and the get had
        // no handler at all, so it reported optlen 0 and left the caller's
        // buffer untouched: whatever uninitialised value was already there
        // read back as the answer.
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        sock->socket.ip_retopts = *(dword_t *) value != 0;
        return 0;
    }
    if (level == IPPROTO_TCP && option == TCP_CONGESTION_) {
        size_t congestion_len = strnlen(value, value_len);
        if (congestion_len == 0 || congestion_len >= sizeof(sock->socket.tcp_congestion))
            return _EINVAL;
        char name[sizeof(sock->socket.tcp_congestion)];
        memcpy(name, value, congestion_len);
        name[congestion_len] = '\0';
        if (!tcp_congestion_known(name))
            return _ENOENT;
        strcpy(sock->socket.tcp_congestion, name);
        return 0;
    }
    if (level == IPPROTO_TCP && option == TCP_DEFER_ACCEPT_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        sock->socket.tcp_defer_accept = *(dword_t *) value;
        return 0;
    }
    // Linux takes TCP_MAXSEG as an advisory cap at any time; Darwin refuses it
    // on an unconnected socket (EINVAL). Remember the guest's value and pass it
    // to the host on a best-effort basis, so the set succeeds and the get
    // reports what was asked for rather than the host's current MSS.
    if (level == IPPROTO_TCP && option == TCP_MAXSEG_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        dword_t mss = *(dword_t *) value;
        if ((int_t) mss < 0)
            return _EINVAL;
        sock->socket.tcp_maxseg = mss;
        int real_mss = (int) mss;
        (void) setsockopt(sock->real_fd, IPPROTO_TCP, TCP_MAXSEG, &real_mss, sizeof(real_mss));
        return 0;
    }

    // See the block in fs/fd.h: Linux always accepts these, so accepting and
    // remembering them is closer than an ENOPROTOOPT no Linux ever returns.
    // SO_BINDTODEVICE: send and receive only through the named interface.
    // setsockopt refused it with ENOPROTOOPT while getsockopt reported success
    // with an empty name, so a program that bound to an interface and then
    // checked was told the bind had happened when it never did. `ping -I lo`
    // failed outright with "can't bind to interface".
    //
    // Darwin spells it IP_BOUND_IF / IPV6_BOUND_IF and takes an interface
    // INDEX, so the name is resolved here. The guest sees the host's own
    // interface names except the loopback's (host_ifindex_by_name). An empty
    // name unbinds, which is how Linux clears it.
    // A socket of a private network namespace (kernel/net_ns.h) has the
    // namespace's links to be bound to and no group to join: none of this
    // reaches the host's interfaces.
    if (sock_net_private_inet(sock)) {
        if (level == SOL_SOCKET_ && option == SO_BINDTODEVICE_) {
            char name[IFNAMSIZ_ + 1] = "";
            struct net_vif_info info = {0};
            memcpy(name, value, value_len < IFNAMSIZ_ ? value_len : IFNAMSIZ_ - 1);
            if (strcmp(name, "lo") == 0)
                info.index = NET_NS_LO_INDEX;
            else if (name[0] != '\0' && net_vif_get(sock->socket.net_ns, 0, name, &info) < 0)
                return _ENODEV;
            return net_emul_bind_device(sock, info.index);
        }
        if (level == SOL_SOCKET_ && option == SO_BINDTOIFINDEX_) {
            int32_t index = 0;
            if (value_len >= sizeof(index))
                memcpy(&index, value, sizeof(index));
            return net_emul_bind_device(sock, index);
        }
        if (sock_mcast_option(level, option))
            return sock_mcast_set(sock, level, option, value, value_len);
        // What it sends to groups: how far, and whether back here too.
        if (sock->socket.net_emul && (level == IPPROTO_IP ? option == IP_MULTICAST_TTL_ || option == IP_MULTICAST_LOOP_ :
                    level == IPPROTO_IPV6 && (option == IPV6_MULTICAST_HOPS_ || option == IPV6_MULTICAST_LOOP_))) {
            if (value_len < (level == IPPROTO_IP ? 1 : sizeof(int32_t)))
                return _EINVAL;
            int32_t v = (unsigned char) value[0];
            if (value_len >= sizeof(v))
                memcpy(&v, value, sizeof(v));
            if (option == (level == IPPROTO_IP ? IP_MULTICAST_LOOP_ : IPV6_MULTICAST_LOOP_))
                v = v != 0;
            else if (v == -1)
                v = 1;
            return v < 0 || v > 255 ? _EINVAL : sockopt_keep(sock, level, option, v);
        }
        // An ICMP socket's own: its filter is kept and applied (ICMP_FILTER
        // is option 1 of SOL_RAW, 255); the rest of that level, and of
        // ICMPv6's, has nothing to set either.
        if (sock->socket.net_emul_icmp && level == 255 && option == 1) {
            if (value_len < sizeof(dword_t))
                return _EINVAL;
            memcpy(&sock->socket.net_emul_icmp_filter, value, sizeof(dword_t));
            return 0;
        }
        if (sock->socket.net_emul && sock_net_emul_dgram(sock) && value_len >= sizeof(dword_t) &&
                ((level == IPPROTO_IP && option == IP_RECVTTL_) ||
                 (level == IPPROTO_IPV6 && option == IPV6_RECVHOPLIMIT_))) {
            dword_t on;
            memcpy(&on, value, sizeof(on));
            if (on != 0)
                sock->socket.wants |= SOCK_WANTS_TTL;
            else
                sock->socket.wants &= ~SOCK_WANTS_TTL;
            return sockopt_keep(sock, level, option, on != 0);
        }
        if (sock->socket.net_emul_icmp && (level == 255 || level == IPPROTO_ICMPV6))
            return 0;
        // Kept: it decides what a wildcard bind takes (net_emul_bind_port).
        if (sock->socket.net_emul && level == IPPROTO_IPV6 && option == IPV6_V6ONLY_) {
            if (sock->socket.domain != AF_INET6_)
                return _ENOPROTOOPT;
            if (value_len < sizeof(dword_t))
                return _EINVAL;
            if (sock->socket.net_emul_bound)
                return _EINVAL;     // not once it is bound, as on Linux
            dword_t on;
            memcpy(&on, value, sizeof(on));
            sock->socket.net_emul_v6only = on != 0;
            return 0;
        }
        if (sock->socket.net_emul && !option_is_kept_for_all(level, option) &&
                (level == IPPROTO_IP || level == IPPROTO_TCP || level == IPPROTO_UDP || level == IPPROTO_IPV6))
            return emul_option_set(sock, level, option, value, value_len);
    }
    if (level == SOL_SOCKET_ && option == SO_BINDTODEVICE_) {
        return setsockopt_bindtodevice(sock, value, value_len);
    }

    // SOL_SOCKET options Linux accepts unconditionally and Darwin has no knob
    // for. Remembered and reported back, the same way the TCP block below
    // already does -- refusing them with ENOPROTOOPT is a state real Linux
    // never produces.
    if (level == SOL_SOCKET_ &&
            (option == SO_PRIORITY_ || option == SO_MARK_ ||
             option == SO_BUSY_POLL_ || option == SO_NO_CHECK_ ||
             option == SO_PREFER_BUSY_POLL_ || option == SO_BUSY_POLL_BUDGET_ ||
             option == SO_INCOMING_CPU_)) {
        return setsockopt_kept_socket(sock, option, value, value_len);
    }

    if (level == SOL_SOCKET_ && option == SO_PEEK_OFF_)
        return setsockopt_peek_off(sock, value, value_len);

    // Two options whose whole value is a promise to deliver something
    // later, and AOK cannot deliver any of it. Turning them ON is refused
    // rather than accepted-and-ignored, because a caller that succeeds here
    // goes on to WAIT for what it was promised:
    //
    //   SO_ZEROCOPY makes send(MSG_ZEROCOPY) return before the data is
    //   copied and report completion on the error queue. Without the
    //   notification the sender never learns its buffer is free again and
    //   blocks on a completion that is never coming.
    //
    //   SO_TIMESTAMPING's transmit flags do the same through the error
    //   queue, and its receive flags promise SCM_TIMESTAMPING control
    //   messages that would never arrive.
    //
    // EOPNOTSUPP is what Linux itself returns for SO_ZEROCOPY on a family
    // that cannot do it, so callers already handle it. Turning them OFF is
    // accepted: it asks for nothing.
    if (level == SOL_SOCKET_ &&
            (option == SO_ZEROCOPY_ || option == SO_TIMESTAMPING_ || option == SO_TIMESTAMPING_NEW_)) {
        return setsockopt_promised_later(value, value_len);
    }

    // SO_RCVBUF/SO_SNDBUF: Linux stores TWICE what it is asked for and
    // reports the doubled number back, so a program that sets 8192 and reads
    // 8192 concludes the kernel truncated its request. It also clamps -- to
    // net.core.{r,w}mem_max on the way in (the FORCE variants skip that and
    // need CAP_NET_ADMIN) and to a floor on the way out, so a request of 0
    // is legal and yields the minimum rather than EINVAL.
    //
    // The host is still asked for the undoubled size, best-effort: Darwin has
    // its own limits and rejects 0 outright, and the guest-visible number is
    // the one that has to follow Linux's rules.
    if (level == SOL_SOCKET_ && sock->real_fd >= 0 &&
            (option == SO_RCVBUF_ || option == SO_SNDBUF_ ||
             option == SO_RCVBUFFORCE_ || option == SO_SNDBUFFORCE_)) {
        return setsockopt_buffer_size(sock, option, value, value_len);
    }

    if (level == IPPROTO_TCP &&
            (option == TCP_SYNCNT_ || option == TCP_LINGER2_ ||
             option == TCP_WINDOW_CLAMP_ || option == TCP_USER_TIMEOUT_ ||
             option == TCP_QUICKACK_)) {
        return setsockopt_kept_tcp(sock, option, value, value_len);
    }
    if (level == IPPROTO_TCP && option == TCP_FASTOPEN_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        // Remember the queue length so the get reports it, as Linux does;
        // it was discarded and the get hardcoded 0.
        sock->socket.tcp_fastopen = *(dword_t *) value;
        return 0;
    }

    if (level == SOL_SOCKET_ && option == SO_PASSCRED_) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        if (sock->socket.domain == AF_NETLINK_) {
            sock->socket.unix_passcred = (*(dword_t *) value) != 0;
            return 0;
        }
        // Accepted on every family, as Linux does. It only MEANS anything
        // where credentials travel (AF_UNIX, netlink) -- setting it on a TCP
        // socket is a no-op there too -- but refusing it was a state real
        // Linux never produces, and libraries that set it unconditionally
        // before deciding what kind of socket they have saw an error.
        sock->socket.unix_passcred = (*(dword_t *) value) != 0;
        return 0;
    }
    if (sock->socket.domain == AF_NETLINK_ && sock->real_fd < 0 && level == SOL_NETLINK_) {
        return setsockopt_netlink_level(sock, option, value, value_len);
    }
    if (sock->socket.domain == AF_NETLINK_ && sock->real_fd < 0) {
        // No real fd to ask the host kernel for these, so track what was
        // requested (Linux's kernel doubles SO_RCVBUF/SO_SNDBUF/the FORCE
        // variants) and hand it back on getsockopt.
        if (level == SOL_SOCKET_ &&
                (option == SO_RCVBUF_ || option == SO_RCVBUFFORCE_ ||
                 option == SO_SNDBUF_ || option == SO_SNDBUFFORCE_)) {
            if (value_len < sizeof(dword_t))
                return _EINVAL;
            // The rules every socket's buffers follow (above): the FORCE
            // forms take CAP_NET_ADMIN, the plain ones stop at rmem_max and
            // wmem_max, and there is a floor. The receive figure is a real
            // limit here -- netlink_reply_admit_locked -- so a request for
            // two gigabytes must not be taken at its word.
            bool force = option == SO_RCVBUFFORCE_ || option == SO_SNDBUFFORCE_;
            bool rcv = option == SO_RCVBUF_ || option == SO_RCVBUFFORCE_;
            if (force && !current_capable(CAP_NET_ADMIN_))
                return _EPERM;
            uint32_t requested = *(dword_t *) value;
            if (requested > (uint32_t) INT32_MAX / 2)
                requested = (uint32_t) INT32_MAX / 2;
            if (!force && requested > SOCK_MEM_MAX)
                requested = SOCK_MEM_MAX;
            uint32_t doubled = requested * 2;
            uint32_t floor = rcv ? SOCK_MIN_RCVBUF : SOCK_MIN_SNDBUF;
            if (doubled < floor)
                doubled = floor;
            if (rcv)
                sock->socket.netlink_rcvbuf = doubled;
            else
                sock->socket.netlink_sndbuf = doubled;
            return 0;
        }
        if (level == SOL_SOCKET_ &&
                (option == SO_RCVTIMEO_OLD_ || option == SO_SNDTIMEO_OLD_ ||
                 option == SO_RCVTIMEO_ || option == SO_SNDTIMEO_))
            return netlink_timeo_set(sock, option, value, value_len, abi);
        // A fake socket is never actually put on the wire, so REUSEADDR/PORT
        // are meaningless here -- but systemd sets SO_REUSEADDR unconditionally
        // on every listening socket it creates, including its kobject-uevent
        // netlink socket, before this option list existed to catch it. That
        // fell through to a real setsockopt(-1, ...) call and got EBADF
        // ("Failed to create listening socket (kobject-uevent 1): Bad file
        // descriptor"), so systemd-udevd.service (and therefore udev as a
        // whole) never started.
        if (level == SOL_SOCKET_ &&
                (option == SO_ATTACH_FILTER_ || option == SO_DETACH_FILTER_ ||
                 option == SO_REUSEADDR_ || option == SO_REUSEPORT_ ||
                 // The other half of what sd-netlink sets unconditionally
                 // on an rtnetlink manager socket (binds it to the
                 // loopback ifindex) -- see the NETLINK_PKTINFO_ comment
                 // in the SOL_NETLINK block for why accepting these is
                 // safe now. A fake socket isn't on any real interface;
                 // there's nothing to bind, so no-op.
                 option == SO_BINDTODEVICE_ || option == SO_BINDTOIFINDEX_)) {
            return 0;
        }
    }
    if (level == SOL_SOCKET_ && option == SO_BINDTOIFINDEX_ && sock->real_fd >= 0 &&
            (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_)) {
        // Linux SO_BINDTOIFINDEX restricts a socket to one interface.
        // Darwin's real equivalent is IP_BOUND_IF (IPPROTO_IP, per-socket
        // ifindex). systemd-resolved binds its DNS stub sockets to the
        // loopback ifindex this way and treats failure as fatal. The
        // guest's ifindexes come from the host's if_nametoindex (that's
        // what the netlink link dumps report), so the value maps 1:1.
        // If the host refuses (unknown index for a synthesized guest
        // view), fall back to success: every NAT'd guest endpoint already
        // lives on host loopback, so the restriction this asks for is
        // already structurally true.
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        dword_t ifindex = *(dword_t *) value;
        // It is SO_BINDTODEVICE by number, and either says what the other set.
        char name[NET_VIF_NAME_MAX] = "";
        if (!net_vif_main_name(ifindex, name))
            name[0] = '\0';
        if (net_vif_get(NULL, (int) ifindex, NULL, NULL) == 0) {
            snprintf(sock->socket.so_bindtodevice, sizeof(sock->socket.so_bindtodevice), "%s", name);
            ifindex = 0;
        }
#ifdef IP_BOUND_IF
        setsockopt(sock->real_fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex));
        snprintf(sock->socket.so_bindtodevice, sizeof(sock->socket.so_bindtodevice), "%s", name);
#endif
        return 0;
    }
    if (level == SOL_SOCKET_ && (option == SO_RCVTIMEO_OLD_ || option == SO_SNDTIMEO_OLD_)) {
        if (value_len < guest_timeval_size(abi))
            return _EINVAL;
        struct timeval guest_timeout;
        if (read_guest_timeval_abi(abi, value_addr, &guest_timeout))
            return _EFAULT;
        struct timeval host_timeout = {
            .tv_sec = guest_timeout.tv_sec,
            .tv_usec = guest_timeout.tv_usec,
        };
        int err = setsockopt(sock->real_fd, SOL_SOCKET,
                option == SO_RCVTIMEO_OLD_ ? SO_RCVTIMEO : SO_SNDTIMEO,
                &host_timeout, sizeof(host_timeout));
        if (err < 0)
            return errno_map();
        return 0;
    }
    if (level == SOL_SOCKET_) {
        if (option == SO_REUSEADDR_) {
            if (value_len < sizeof(dword_t))
                return _EINVAL;
            sock->socket.reuseaddr = (*(dword_t *) value) != 0;
        } else if (option == SO_REUSEPORT_) {
            if (value_len < sizeof(dword_t))
                return _EINVAL;
            sock->socket.reuseport = (*(dword_t *) value) != 0;
        }
        if (option == SO_SNDBUFFORCE_) {
            option = SO_SNDBUF_;
        } else if (option == SO_RCVBUFFORCE_) {
            option = SO_RCVBUF_;
        } else if (sockopt_is_linux_soft_unsupported(level, option)) {
            return _ENOPROTOOPT;
        }
    }

    // IP/IPv6 multicast options. These need ABI translation Darwin and Linux
    // disagree on: Linux IP_MULTICAST_TTL/LOOP take an int, Darwin a u_char;
    // Linux IP_ADD_MEMBERSHIP takes struct ip_mreqn (with an imr_ifindex
    // field) while Darwin only has struct ip_mreq. They matter because
    // systemd-resolved allocates an LLMNR/mDNS multicast scope for EVERY link
    // during coldplug, and a setsockopt failure there doesn't just disable
    // LLMNR -- it propagates up as "Failed to process RTNL link message",
    // leaving resolved with zero usable links so it exits ("Could not create
    // manager: No data available") and takes ALL name resolution down with
    // it (nsswitch "resolve [!UNAVAIL=return]"). Actual LAN multicast can't
    // work under iSH regardless, so accept these best-effort: translate what
    // Darwin understands, and never fail the guest call on the host's
    // rejection -- unicast DNS, the part that matters, doesn't depend on it.
    if (level == IPPROTO_IP &&
            (option == IP_MULTICAST_TTL_ || option == IP_MULTICAST_LOOP_)) {
        // Linux accepts either a single byte or an int for these two options
        // (a documented historic quirk of ip_setsockopt: optlen >= 1 reads one
        // byte, optlen >= sizeof(int) reads an int). avahi-daemon passes a
        // uint8_t TTL; rejecting the 1-byte form made its IPv4 mDNS socket
        // setup fail ("IP_MULTICAST_TTL failed: Invalid argument") and dropped
        // it to IPv6-only mode.
        if (value_len < 1)
            return _EINVAL;
        int32_t asked = value_len >= sizeof(dword_t) ? *(int32_t *) value : *(unsigned char *) value;
        if (option == IP_MULTICAST_LOOP_)
            asked = asked != 0;
        else if (asked == -1)
            asked = 1;
        if (asked < 0 || asked > 255)
            return _EINVAL;
        unsigned char host_val = (unsigned char) asked;
        int real_opt = option == IP_MULTICAST_TTL_ ? IP_MULTICAST_TTL : IP_MULTICAST_LOOP;
        (void) setsockopt(sock->real_fd, IPPROTO_IP, real_opt, &host_val, sizeof(host_val));
        return 0;
    }
    if (level == IPPROTO_IPV6 &&
            (option == IPV6_MULTICAST_HOPS_ || option == IPV6_MULTICAST_LOOP_)) {
        if (value_len < sizeof(dword_t))
            return _EINVAL;
        int host_val = *(dword_t *) value;
        int real_opt = option == IPV6_MULTICAST_HOPS_ ? IPV6_MULTICAST_HOPS : IPV6_MULTICAST_LOOP;
        (void) setsockopt(sock->real_fd, IPPROTO_IPV6, real_opt, &host_val, sizeof(host_val));
        return 0;
    }
    // Group membership: this used to be an unconditional no-op (see git
    // blame), which kept systemd-resolved's per-link LLMNR/mDNS scope setup
    // from failing and cascading into total DNS breakage -- but it also
    // meant NO guest program's multicast group join ever reached the real
    // host socket, so anything that needs to RECEIVE multicast (avahi/mDNS,
    // SSDP/UPnP discovery, ...) silently got nothing. Actually join now.
    if (sock_mcast_option(level, option))
        return sock_mcast_set(sock, level, option, value, value_len);
    int real_opt = sock_opt_to_real(option, level);
    if (real_opt < 0)
        // Linux reports an option the level does not recognise as
        // ENOPROTOOPT; EINVAL is for a malformed argument. Probing code
        // treats ENOPROTOOPT as "not available, carry on" and EINVAL as a
        // hard error, so the distinction is load-bearing. (The soft-unsupported
        // list this replaces was the same fix applied one option at a time.)
        return _ENOPROTOOPT;
    int real_level = sock_level_to_real(level);

    if (real_opt == 0)
        return _ENOPROTOOPT;

    if (level == IPPROTO_TCP && (option == TCP_KEEPIDLE_ || option == TCP_KEEPINTVL_ || option == TCP_KEEPCNT_) &&
            value_len >= sizeof(int32_t)) {
        int32_t v = *(int32_t *) value;
        if (v < 1 || v > (option == TCP_KEEPCNT_ ? 127 : 32767))
            return _EINVAL;
    }
    // Linux reads an int and lets the rest be; the host wants its exact size.
    // (IPV6_PKTINFO is a structure.)
    if (level == IPPROTO_IPV6 && option != 50 && value_len > sizeof(int32_t))
        value_len = sizeof(int32_t);
    if (level == IPPROTO_IP && option == IP_TTL_ && value_len >= sizeof(int32_t)) {
        int32_t ttl;
        memcpy(&ttl, value, sizeof(ttl));
        if (ttl == -1)
            ttl = 64;       // the system's own
        if (ttl < 1 || ttl > 255)
            return _EINVAL;
        memcpy(value, &ttl, sizeof(ttl));
    }
    if (level == IPPROTO_IP && option == IP_TOS_ && sock->socket.type == SOCK_STREAM_ && value_len >= sizeof(int32_t))
        *(int32_t *) value &= ~3;
    int err = setsockopt(sock->real_fd, real_level, real_opt, value, value_len);
    if (err < 0) {
        const bool whole = value_len >= (level == SOL_SOCKET_ && option == SO_LINGER_ ? sizeof(struct linger) :
                sizeof(int32_t));
        if (errno != EINVAL || !whole || !sock_is_finished(sock))
            return errno == 0 ? _EINVAL : errno_map();
    }
    if (level == IPPROTO_TCP && sock->socket.type == SOCK_STREAM_ && !sock->socket.net_emul &&
            value_len >= sizeof(int32_t) &&
            (option == TCP_CORK_ ? *(int32_t *) value == 0 : option == TCP_NODELAY_ && *(int32_t *) value != 0))
        tcp_send_held(sock);
    // Remembered as well: the host's default for the first is not Linux's, and
    // the others decide what recvmsg passes on.
    if (value_len >= sizeof(int32_t) &&
            ((level == IPPROTO_TCP && option == TCP_KEEPCNT_) || (level == IPPROTO_IP && option == IP_PKTINFO_) ||
             (level == IPPROTO_IPV6 && (option == IPV6_RECVPKTINFO_ || option == IPV6_RECVHOPLIMIT_)))) {
        (void) sockopt_keep(sock, level, option, *(int32_t *) value);
        if (level == IPPROTO_IPV6)
            sockopt_host_tell_v6(sock);
    }
    return 0;
}

uint8_t sock_ttl(struct fd *sock, bool v6) {
    const dword_t level = v6 ? IPPROTO_IPV6 : IPPROTO_IP, option = v6 ? IPV6_UNICAST_HOPS_ : IP_TTL_;
    int64_t kept = 0;
    if (sockopt_kept_value(sock, level, option, &kept))
        return (uint8_t) kept;
    int ttl = 0;
    socklen_t len = sizeof(ttl);
    if (sock->socket.net_emul || getsockopt(sock->real_fd, (int) level, v6 ? IPV6_UNICAST_HOPS : IP_TTL, &ttl, &len) < 0 || ttl < 0)
        return 0;
    return (uint8_t) ttl;
}

int_t sys_setsockopt_guest(fd_t sock_fd, dword_t level, dword_t option, guest_addr_t value_addr, dword_t value_len) {
    return sys_setsockopt_guest_abi(sock_fd, level, option, value_addr, value_len, GUEST_ABI_I386);
}

int_t sys_setsockopt(fd_t sock_fd, dword_t level, dword_t option, addr_t value_addr, dword_t value_len) {
    return sys_setsockopt_guest(sock_fd, level, option, value_addr, value_len);
}

int_t sys_setsockopt_amd64(fd_t sock_fd, dword_t level, dword_t option, addr_t value_addr, dword_t value_len) {
    return sys_setsockopt_guest_abi(sock_fd, level, option, value_addr, value_len, GUEST_ABI_AMD64);
}

int_t sys_setsockopt_amd64_guest(fd_t sock_fd, dword_t level, dword_t option, guest_addr_t value_addr, dword_t value_len) {
    return sys_setsockopt_guest_abi(sock_fd, level, option, value_addr, value_len, GUEST_ABI_AMD64);
}

static void sockopt_store_value(void *dst, dword_t dst_len, dword_t *result_len,
        const void *src, dword_t src_len) {
    size_t copy_len = dst_len < src_len ? dst_len : src_len;
    if (copy_len != 0)
        memcpy(dst, src, copy_len);
    // Linux clamps the option's natural size to the caller's buffer and writes
    // THAT back through optlen -- a short buffer truncates silently, it is not
    // an error. Reporting the natural size instead told the caller more bytes
    // had been written than the buffer could hold.
    *result_len = (dword_t) copy_len;
}

bool sockopt_is_linux_soft_unsupported(dword_t level, dword_t option) {
    if (level != SOL_SOCKET_)
        return false;
    switch (option) {
        case SO_PEERSEC_:
            return true;
    }
    return false;
}

// The read side of netlink_timeo_set. A short buffer truncates, as it does on
// Linux.
static void netlink_timeo_get(struct fd *sock, dword_t option, enum guest_abi abi,
        char *value, dword_t user_value_len, dword_t *value_len) {
    lock(&sock->socket.netlink_reply_lock, 0);
    struct timespec timeo = option == SO_RCVTIMEO_OLD_ || option == SO_RCVTIMEO_
            ? sock->socket.netlink_rcvtimeo : sock->socket.netlink_sndtimeo;
    unlock(&sock->socket.netlink_reply_lock);
    int64_t sec = timeo.tv_sec;
    int64_t usec = timeo.tv_nsec / 1000;
    if ((option == SO_RCVTIMEO_OLD_ || option == SO_SNDTIMEO_OLD_) && abi == GUEST_ABI_I386) {
        int32_t tv[2] = {(int32_t) sec, (int32_t) usec};
        sockopt_store_value(value, user_value_len, value_len, tv, sizeof(tv));
    } else {
        int64_t tv[2] = {sec, usec};
        sockopt_store_value(value, user_value_len, value_len, tv, sizeof(tv));
    }
}

static bool sock_has_peer(struct fd *sock) {
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    return getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) == 0;
}

// IP_MTU: the largest packet of the route, or else the link, that what is sent to the peer leaves by. (What a
// router further on can take is not known.) ENOTCONN with no peer.
static int sock_path_mtu(struct fd *sock) {
    bool v6;
    uint8_t dst[16] = {0};
    const bool emul = sock->socket.net_emul;
    if (emul) {
        if (sock->socket.net_emul_dest_port == 0 || net_stack_no_peer(sock) || net_emul_pair_over(sock))
            return _ENOTCONN;
        v6 = sock->socket.net_emul_peer_set && sock->socket.net_emul_peer_v6;
        if (sock->socket.net_emul_peer_set)
            memcpy(dst, sock->socket.net_emul_peer_addr, 16);
        else
            dst[0] = 127, dst[3] = 1;
    } else {
        struct sockaddr_storage peer;
        socklen_t len = sizeof(peer);
        if (net_stack_no_peer(sock) || getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) < 0)
            return _ENOTCONN;
        net_main_peer_name(sock, &peer);
        v6 = net_emul_addr_bytes(&peer, dst);
    }
    // (An IPv4 packet has sixteen bits for its length.)
    const int here = v6 ? 65536 : 65535;
    static const uint8_t lo6[16] = {[15] = 1};
    if (v6 ? memcmp(dst, lo6, 16) == 0 : dst[0] == 127)
        return here;
    struct net_namespace *ns = emul ? sock->socket.net_ns : NULL;
    const struct net_vif_ask ask = {.oif = emul ? net_emul_device(sock) : 0, .mark = sock->socket.so_mark, .uid = current->euid};
    struct net_vif_way way = {0};
    struct net_vif_info info;
    const bool known = net_vif_way(ns, v6, dst, &ask, &way) == 0;
    // A route's own word on it comes first.
    if (known && way.metrics.value[NET_VIF_RTAX_MTU] != 0)
        return (int) way.metrics.value[NET_VIF_RTAX_MTU];
    if (known && !way.host) {
        if (way.local || way.oif == 0 || (emul && way.oif == NET_NS_LO_INDEX))
            return here;
        if (net_vif_get(ns, way.oif, NULL, &info) == 0 && info.mtu != 0)
            return (int) info.mtu;
    }
    struct host_reach reach;
    if (!emul && host_reaches(v6, dst, &reach)) {
        if (reach.own)
            return here;
        struct ifreq req;
        memset(&req, 0, sizeof(req));
        if (host_ifname_by_index(reach.ifindex, req.ifr_name) != NULL && ioctl(sock->real_fd, SIOCGIFMTU, &req) == 0 && req.ifr_mtu > 0)
            return req.ifr_mtu;
    }
    return 1500;
}

// SO_MEMINFO: Linux's SK_MEMINFO_*. What is queued to be read and the two
// limits; the rest is an allocator's bookkeeping, and there is none here.
static void sock_meminfo(struct fd *sock, dword_t mem[9]) {
    memset(mem, 0, 9 * sizeof(mem[0]));
    int queued = 0, rcv = 212992, snd = 212992;
    if (sock->real_fd >= 0) {
        socklen_t len = sizeof(int);
        (void) ioctl(sock->real_fd, FIONREAD, &queued);
        (void) getsockopt(sock->real_fd, SOL_SOCKET, SO_RCVBUF, &rcv, &len);
        len = sizeof(int);
        (void) getsockopt(sock->real_fd, SOL_SOCKET, SO_SNDBUF, &snd, &len);
    }
    mem[0] = queued > 0 ? (dword_t) queued : 0;
    mem[1] = sock->socket.so_rcvbuf_set ? sock->socket.so_rcvbuf : (dword_t) rcv;
    mem[3] = sock->socket.so_sndbuf_set ? sock->socket.so_sndbuf : (dword_t) snd;
}

// The options that name the other end: SO_PEERNAME, SO_PEERPIDFD and
// SO_PEERGROUPS.
static int_t getsockopt_peer(fd_t sock_fd, struct fd *sock, dword_t option,
        guest_addr_t value_addr, guest_addr_t len_addr, dword_t size) {
    if (option == SO_PEERNAME_) {
        int_t err = sys_getpeername_common(sock_fd, value_addr, len_addr);
        if (err < 0)
            return err;
        // Unlike getpeername, a buffer larger than the name is refused.
        dword_t len;
        if (user_get(len_addr, len))
            return _EFAULT;
        if (user_put(len_addr, size))
            return _EFAULT;
        return len < size ? _EINVAL : 0;
    }
    struct ucred_ cred;
    int err = unix_socket_finish_peer(sock);
    if (err < 0 && err != _ENOTCONN)
        return err;
    if (sock->socket.domain != AF_LOCAL_ || !unix_socket_get_peer_cred(sock, &cred))
        return _ENODATA;
    if (option == SO_PEERPIDFD_) {
        dword_t len = size < sizeof(fd_t) ? size : sizeof(fd_t);
        struct fd *pidfd = ucred_pidfd(&cred);
        if (IS_ERR(pidfd))
            return PTR_ERR(pidfd);
        fd_t f = f_install(pidfd, O_CLOEXEC_);
        if (f < 0)
            return f;
        if (user_put(len_addr, len) || user_write(value_addr, &f, len)) {
            f_close(f);
            return _EFAULT;
        }
        return 0;
    }
    // The groups it had then. Not known after a restore, when those of the
    // process as it is now stand in for them.
    struct unix_groups *groups = unix_socket_get_peer_groups(sock);
    if (groups == NULL) {
        struct task *task = ucred_process(&cred);
        if (task == NULL)
            return _ENODATA;
        groups = malloc(sizeof(*groups) + task->ngroups * sizeof(groups->gid[0]));
        if (groups != NULL) {
            atomic_init(&groups->refs, 1);
            groups->count = task->ngroups;
            memcpy(groups->gid, task->groups, groups->count * sizeof(groups->gid[0]));
        }
        task_ref_cnt_mod(task, -1);
        if (groups == NULL)
            return _ENOMEM;
    }
    int_t res = 0;
    const dword_t len = groups->count * sizeof(uid_t_);
    if (res == 0 && user_put(len_addr, len))
        res = _EFAULT;
    if (res == 0 && size < len)
        res = _ERANGE;
    for (unsigned i = 0; res == 0 && i < groups->count; i++) {
        const uid_t_ gid = current_gid_shown(groups->gid[i]);
        if (user_write(value_addr + i * sizeof(gid), &gid, sizeof(gid)))
            res = _EFAULT;
    }
    unix_groups_put(groups);
    return res;
}

static int_t sys_getsockopt_guest_abi(fd_t sock_fd, dword_t level, dword_t option,
        guest_addr_t value_addr, guest_addr_t len_addr, enum guest_abi abi) {
    STRACE("getsockopt(%d, %d, %d, %#llx, %#llx)", sock_fd, level, option,
            (unsigned long long) value_addr, (unsigned long long) len_addr);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;
    dword_t user_value_len;
    if (user_get(len_addr, user_value_len))
        return _EFAULT;
    // Same unbounded-VLA hazard as sys_setsockopt_guest_abi: user_value_len
    // comes from guest memory at len_addr, entirely guest-controlled.
    if (user_value_len > 4096)
        return _EINVAL;
    char value[user_value_len != 0 ? user_value_len : 1];
    if (user_value_len != 0 && user_read(value_addr, value, user_value_len))
        return _EFAULT;
    dword_t value_len = user_value_len;

    char kept[64];
    dword_t kept_len;
    int table_err;
    if (level == SOL_SOCKET_ && (option == SO_PEERNAME_ || option == SO_PEERPIDFD_ || option == SO_PEERGROUPS_))
        return getsockopt_peer(sock_fd, sock, option, value_addr, len_addr, user_value_len);
    int64_t filtered = 0;
    if (level == SOL_SOCKET_ && option == SO_ATTACH_FILTER_ && (sock->socket.domain == PF_PACKET_ ||
                (sock_runs_filter(sock) && sock_is_filtered(sock)))) {
        // SO_GET_FILTER, as below.
        struct sock_filter_op *ops = user_value_len == 0 ? NULL : calloc(SOCK_FILTER_MAX, sizeof(*ops));
        if (user_value_len != 0 && ops == NULL)
            return _ENOMEM;
        const bool packet = sock->socket.domain == PF_PACKET_;
        const dword_t count = packet ? packet_filter_get(sock, ops, SOCK_FILTER_MAX) : dgram_filter_get(sock, ops, SOCK_FILTER_MAX);
        const int err = user_value_len == 0 ? 0 : user_value_len < count ? _EINVAL :
            user_write(value_addr, ops, count * sizeof(*ops)) ? _EFAULT : 0;
        free(ops);
        return err < 0 ? err : user_put(len_addr, count) ? _EFAULT : 0;
    }
    if (level == SOL_SOCKET_ && option == SO_ATTACH_FILTER_ && sock_takes_filter(sock) &&
            sockopt_kept_value(sock, level, option, &filtered) && filtered) {
        // SO_GET_FILTER, by its other name. The length is in instructions, both ways.
        const struct { uint16_t code; uint8_t jt, jf; uint32_t k; } drop = {.code = 0x06};
        const dword_t one = 1;
        if (user_value_len != 0 && user_write(value_addr, &drop, sizeof(drop)))
            return _EFAULT;
        return user_put(len_addr, one) ? _EFAULT : 0;
    }
    if (sockopt_table_get(sock, level, option, kept, &kept_len, &table_err)) {
        if (table_err < 0)
            return table_err;
        sockopt_store_value(value, user_value_len, &value_len, kept, kept_len);
    } else if (level == SOL_PACKET_ && sock->socket.domain == PF_PACKET_) {
        memset(kept, 0, sizeof(kept));
        memcpy(kept, value, user_value_len < sizeof(int32_t) ? user_value_len : sizeof(int32_t));
        kept_len = user_value_len;
        const int err = packet_option_get(sock, option, kept, &kept_len);
        if (err < 0)
            return err;
        sockopt_store_value(value, user_value_len, &value_len, kept, kept_len);
    } else if (level == SOL_SOCKET_ && option == SO_ERROR_ && sock->socket.domain == PF_PACKET_) {
        const int32_t error = -packet_error_take(sock);
        sockopt_store_value(value, user_value_len, &value_len, &error, sizeof(error));
    } else if (level == SOL_SOCKET_ && option == SO_MEMINFO_) {
        dword_t mem[9];
        sock_meminfo(sock, mem);
        sockopt_store_value(value, user_value_len, &value_len, mem, sizeof(mem));
    } else if (level == SOL_SOCKET_ && option == SO_ATTACH_FILTER_) {
        // SO_GET_FILTER: none is attached.
        value_len = 0;
    } else if (level == SOL_SOCKET_ && option == SO_BINDTOIFINDEX_) {
        dword_t index = sock_net_private_inet(sock) ? (dword_t) net_emul_device(sock) :
            sock->socket.so_bindtodevice[0] == '\0' ? 0 : net_vif_main_index(sock->socket.so_bindtodevice);
        sockopt_store_value(value, user_value_len, &value_len, &index, sizeof(index));
    } else if (level == IPPROTO_TCP && option == TCP_MAXSEG_ && sock->socket.tcp_maxseg == 0 &&
            sock->socket.type == SOCK_STREAM_ && !sock_has_peer(sock)) {
        // Before there is a connection to have one: TCP_MSS_DEFAULT.
        dword_t mss = 536;
        sockopt_store_value(value, user_value_len, &value_len, &mss, sizeof(mss));
    } else if (sock->socket.net_emul && !option_is_kept_for_all(level, option) &&
            (level == IPPROTO_IP || level == IPPROTO_TCP || level == IPPROTO_UDP || level == IPPROTO_IPV6)) {
        // An int for all but TCP_INFO, which is a structure and reads all zero.
        const struct emul_option *known = emul_option(level, option);
        if (known == NULL && sock_opt_to_real(option, level) <= 0 && !(level == IPPROTO_TCP && option == TCP_INFO_) &&
                !(level == IPPROTO_IP && option == IP_MTU_) && !(level == IPPROTO_IPV6 && option == IPV6_MTU_))
            return _ENOPROTOOPT;
        memset(value, 0, user_value_len != 0 ? user_value_len : 1);
        if (!(level == IPPROTO_TCP && option == TCP_INFO_) && value_len > sizeof(dword_t))
            value_len = sizeof(dword_t);
        if (level == IPPROTO_IPV6 && option == IPV6_V6ONLY_ && value_len >= sizeof(dword_t)) {
            dword_t on = sock->socket.net_emul_v6only;
            memcpy(value, &on, sizeof(on));
        }
        if ((level == IPPROTO_IP && option == IP_MTU_) || (level == IPPROTO_IPV6 && option == IPV6_MTU_)) {
            const int mtu = sock_path_mtu(sock);
            if (mtu < 0)
                return mtu;
            if (value_len >= sizeof(mtu))
                memcpy(value, &mtu, sizeof(mtu));
        }
        if (known != NULL && value_len >= sizeof(dword_t)) {
            int64_t is = known->def;
            (void) sockopt_kept_value(sock, level, option, &is);
            const dword_t v = (dword_t) is;
            memcpy(value, &v, sizeof(v));
        }
        const bool v6 = level == IPPROTO_IPV6;
        const bool loop = option == (v6 ? IPV6_MULTICAST_LOOP_ : IP_MULTICAST_LOOP_);
        if ((v6 || level == IPPROTO_IP) && value_len >= sizeof(dword_t) &&
                (loop || option == (v6 ? IPV6_MULTICAST_HOPS_ : IP_MULTICAST_TTL_))) {
            const dword_t v = loop ? sock_mcast_loops(sock, v6) : sock_mcast_ttl(sock, v6);
            memcpy(value, &v, sizeof(v));
        }
    } else if ((level == IPPROTO_IP && option == IP_PKTINFO_ && sock_is_udp(sock)) ||
            (level == IPPROTO_IPV6 && (option == IPV6_RECVPKTINFO_ || option == IPV6_RECVHOPLIMIT_) &&
                sock->socket.domain == AF_INET6_)) {
        // What the guest set: the host's is also on for others that need it.
        int64_t on = 0;
        (void) sockopt_kept_value(sock, level, option, &on);
        const dword_t v = on != 0;
        sockopt_store_value(value, user_value_len, &value_len, &v, sizeof(v));
    } else if (level == SOL_SOCKET_ && (option == SO_DOMAIN_ || option == SO_TYPE_ || option == SO_PROTOCOL_)) {
        dword_t value_p;
        if (option == SO_DOMAIN_)
            value_p = sock->socket.domain;
        else if (option == SO_TYPE_)
            value_p = sock->socket.type;
        else if (option == SO_PROTOCOL_)
            value_p = sock->socket.protocol;
        sockopt_store_value(value, user_value_len, &value_len, &value_p, sizeof(value_p));
    } else if (level == SOL_SOCKET_ && option == SO_PEERCRED_) {
        struct ucred_ cred;
        int err = unix_socket_finish_peer(sock);
        if (err < 0 && err != _ENOTCONN)
            return err;
        lock(&peer_lock, 0);
        if (sock->socket.domain != AF_LOCAL_) {
            cred.pid = 0;
            cred.uid = cred.gid = -1;
        } else if (sock->socket.unix_peer_cred_valid) {
            cred = sock->socket.unix_peer_cred;
        } else if (sock->socket.unix_peer != NULL) {
            cred = sock->socket.unix_peer->socket.unix_cred;
        } else {
            cred.pid = 0;
            cred.uid = cred.gid = -1;
        }
        unlock(&peer_lock);
        // As the asker's namespaces name the peer: 0 for a process outside
        // its pid namespace.
        cred.pid = current_pid_shown_or_zero(cred.pid);
        if (cred.uid != (uid_t_) -1)
            cred.uid = current_uid_shown(cred.uid);
        if (cred.gid != (uid_t_) -1)
            cred.gid = current_gid_shown(cred.gid);
        sockopt_store_value(value, user_value_len, &value_len, &cred, UCRED_SIZE);
    } else if (level == SOL_SOCKET_ && option == SO_PASSCRED_) {
        dword_t passcred;
        // Readable on every family, as Linux is: setsockopt accepts it
        // everywhere (it only MEANS anything where credentials travel), so
        // the read has to answer everywhere too.
        passcred = sock->socket.unix_passcred;
        sockopt_store_value(value, user_value_len, &value_len, &passcred, sizeof(passcred));
    } else if (level == SOL_SOCKET_ && option == SO_REUSEADDR_ && sock->socket.host_reuse_ours) {
        dword_t reuseaddr = sock->socket.reuseaddr ? 1 : 0;
        sockopt_store_value(value, user_value_len, &value_len, &reuseaddr, sizeof(reuseaddr));
    } else if (level == SOL_SOCKET_ && option == SO_REUSEPORT_ &&
            sock->socket.type == SOCK_DGRAM_ && sock->real_fd >= 0 &&
            (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_)) {
        // What the guest set, not what the host has: bind() turns the host's
        // on for a UDP socket with SO_REUSEADDR (sock_udp_reuseaddr_share).
        dword_t reuseport = sock->socket.reuseport ? 1 : 0;
        sockopt_store_value(value, user_value_len, &value_len, &reuseport, sizeof(reuseport));
    } else if (level == SOL_SOCKET_ && option == SO_ACCEPTCONN_) {
        // Report our own tracked listen() state. Darwin's getsockopt does not
        // support querying SO_ACCEPTCONN (it returns ENOPROTOOPT), so passing
        // it through leaked that error where Linux reports 0/1.
        dword_t acceptconn = sock->socket.listening ? 1 : 0;
        sockopt_store_value(value, user_value_len, &value_len, &acceptconn, sizeof(acceptconn));
    } else if (sock->socket.domain == AF_NETLINK_ && sock->real_fd < 0 && level == SOL_SOCKET_ &&
            (option == SO_RCVBUF_ || option == SO_SNDBUF_)) {
        // Mirrors the setsockopt tracking above -- no real fd to ask the host
        // for these on a fake netlink socket.
        dword_t bufsize = option == SO_RCVBUF_ ? sock->socket.netlink_rcvbuf : sock->socket.netlink_sndbuf;
        sockopt_store_value(value, user_value_len, &value_len, &bufsize, sizeof(bufsize));
    } else if (sock->socket.domain == AF_NETLINK_ && sock->real_fd < 0 && level == SOL_SOCKET_ &&
            (option == SO_RCVTIMEO_OLD_ || option == SO_SNDTIMEO_OLD_ ||
             option == SO_RCVTIMEO_ || option == SO_SNDTIMEO_)) {
        netlink_timeo_get(sock, option, abi, value, user_value_len, &value_len);
    } else if (sock->socket.domain == AF_NETLINK_ && sock->real_fd < 0 && level == SOL_NETLINK_) {
        if (option == NETLINK_CAP_ACK_ || option == NETLINK_EXT_ACK_ || option == NETLINK_GET_STRICT_CHK_ ||
                option == NETLINK_NO_ENOBUFS_) {
            dword_t enabled =
                option == NETLINK_NO_ENOBUFS_ ? sock->socket.netlink_no_enobufs :
                option == NETLINK_CAP_ACK_ ? sock->socket.netlink_cap_ack :
                option == NETLINK_EXT_ACK_ ? sock->socket.netlink_ext_ack :
                sock->socket.netlink_get_strict_chk;
            sockopt_store_value(value, user_value_len, &value_len, &enabled, sizeof(enabled));
        } else if (option == NETLINK_LIST_MEMBERSHIPS_) {
            dword_t memberships[32];
            dword_t count = 0;
            for (dword_t group = 1; group <= 32; group++) {
                uint32_t bit = 1u << (group - 1);
                if (sock->socket.netlink_groups & bit)
                    memberships[count++] = group;
            }
            sockopt_store_value(value, user_value_len, &value_len, memberships, count * sizeof(dword_t));
        } else {
            return _ENOPROTOOPT;
        }
    } else if (level == SOL_SOCKET_ && option == SO_BINDTODEVICE_) {
        // The interface name this socket was bound to, or nothing (optlen 0)
        // if it never was -- which is what Linux reports for an unbound
        // socket, and what OpenSSH's sys_get_rdomain() VRF probe expects. It
        // used to report that unconditionally, while setsockopt refused the
        // bind outright, so a caller was told a bind had happened that never
        // could.
        size_t name_len = strlen(sock->socket.so_bindtodevice);
        if (name_len == 0)
            value_len = 0;
        else
            sockopt_store_value(value, user_value_len, &value_len,
                    sock->socket.so_bindtodevice, (dword_t) name_len + 1);
    } else if (sockopt_is_linux_soft_unsupported(level, option)) {
        return _ENOPROTOOPT;
    } else if (level == SOL_SOCKET_ && (option == SO_RCVTIMEO_OLD_ || option == SO_SNDTIMEO_OLD_)) {
        struct timeval host_timeout;
        socklen_t host_timeout_len = sizeof(host_timeout);
        int err = getsockopt(sock->real_fd, SOL_SOCKET,
                option == SO_RCVTIMEO_OLD_ ? SO_RCVTIMEO : SO_SNDTIMEO,
                &host_timeout, &host_timeout_len);
        if (err < 0)
            return errno_map();
        if (abi == GUEST_ABI_AMD64) {
            struct amd64_timeval_ guest_timeout = {
                .sec = host_timeout.tv_sec,
                .usec = host_timeout.tv_usec,
            };
            sockopt_store_value(value, user_value_len, &value_len, &guest_timeout, sizeof(guest_timeout));
        } else {
            struct timeval_ guest_timeout = {
                .sec = host_timeout.tv_sec,
                .usec = host_timeout.tv_usec,
            };
            sockopt_store_value(value, user_value_len, &value_len, &guest_timeout, sizeof(guest_timeout));
        }
    } else if (level == IPPROTO_ICMPV6 && option == ICMP6_FILTER_) {
        if (sock->socket.type != SOCK_RAW_ || sock->socket.protocol != IPPROTO_ICMPV6)
            return _ENOPROTOOPT;
        sockopt_store_value(value, user_value_len, &value_len,
                sock->socket.icmp6_filter, sizeof(sock->socket.icmp6_filter));
    } else if ((level == IPPROTO_IP && option == IP_MTU_) ||
            (level == IPPROTO_IPV6 && option == IPV6_MTU_ && sock->socket.domain == AF_INET6_)) {
        // Linux-only read of the connected socket's current path MTU
        // (ENOTCONN when unconnected); Darwin has no equivalent, and letting
        // it fall through to EINVAL broke systemd-resolved: its
        // dns_scope_emit_one() tolerates ENOTCONN from socket_get_mtu() but
        // treats any other errno as fatal for the send attempt, so every
        // UDP DNS transaction died with "Failed to read socket MTU: Invalid
        // argument" and rotated to the next server until MaxAttemptsReached
        // -- no query ever hit the wire.
        const int path = sock_path_mtu(sock);
        if (path < 0)
            return path;
        dword_t mtu = (dword_t) path;
        int64_t less = 0;
        if (level == IPPROTO_IPV6 && sockopt_kept_value(sock, level, option, &less) && less != 0 && less < mtu)
            mtu = (dword_t) less;
        sockopt_store_value(value, user_value_len, &value_len, &mtu, sizeof(mtu));
    } else if (level == SOL_SOCKET_ &&
               (option == SO_ZEROCOPY_ || option == SO_TIMESTAMPING_ || option == SO_TIMESTAMPING_NEW_ ||
                option == SO_PEEK_OFF_)) {
        // setsockopt refuses to turn these on (see there), so the answer is
        // always the off value -- 0, and -1 for the peek offset, which is how
        // Linux spells "no offset". Answering at all is the point: a caller
        // that reads back what it set is entitled to a number, not EINVAL.
        dword_t v = option == SO_PEEK_OFF_ ? sock->socket.so_peek_off : 0;
        sockopt_store_value(value, user_value_len, &value_len, &v, sizeof(v));
    } else if (level == SOL_SOCKET_ && option == SO_NETNS_COOKIE_) {
        // A number for the socket's network namespace that no other has.
        if (user_value_len != sizeof(qword_t))
            return _EINVAL;
        qword_t cookie = sock->socket.net_ns != NULL ? sock->socket.net_ns->inode : 1;
        sockopt_store_value(value, user_value_len, &value_len, &cookie, sizeof(cookie));
    } else if (level == IPPROTO_IP && option == IP_RETOPTS_) {
        dword_t retopts = sock->socket.ip_retopts;
        sockopt_store_value(value, user_value_len, &value_len, &retopts, sizeof(retopts));
    } else if (level == SOL_SOCKET_ &&
               (option == SO_RCVBUF_ || option == SO_SNDBUF_) &&
               (option == SO_RCVBUF_ ? sock->socket.so_rcvbuf_set
                                     : sock->socket.so_sndbuf_set)) {
        // What the guest last asked for, in Linux's doubled-and-clamped form.
        // Only once it HAS asked: before that the host's own default is the
        // better answer, and it already matches.
        dword_t v = option == SO_RCVBUF_ ? sock->socket.so_rcvbuf
                                         : sock->socket.so_sndbuf;
        sockopt_store_value(value, user_value_len, &value_len, &v, sizeof(v));
    } else if (level == IPPROTO_IPV6 && sock->socket.domain != AF_INET6_) {
        // An IPv6 option on a socket that is not IPv6 is not a bad option --
        // it is a level this socket does not have. Linux dispatches socket
        // options by family and lands in no IPv6 handler at all, which is
        // EOPNOTSUPP, the same answer it gives for a wholly unknown level.
        // AOK recognised the level regardless of the family and reported
        // ENOPROTOOPT ("no such option"), which tells a caller probing for
        // IPv6 support the wrong thing about why.
        return _EOPNOTSUPP;
    } else if (level == IPPROTO_IP && option == IP_RECVERR_) {
        dword_t recverr = sock->socket.ip_recverr;
        sockopt_store_value(value, user_value_len, &value_len, &recverr, sizeof(recverr));
    } else if (level == IPPROTO_IPV6 && option == IPV6_RECVERR_) {
        dword_t recverr = sock->socket.ipv6_recverr;
        sockopt_store_value(value, user_value_len, &value_len, &recverr, sizeof(recverr));
    } else if (level == SOL_SOCKET_ && option == SO_ERROR_) {
        dword_t socket_error;
        if (sock->socket.domain == AF_NETLINK_ && sock->real_fd < 0) {
            socket_error = 0;
        } else {
            int real_error;
            socklen_t real_error_len = sizeof(real_error);
            int err = sock_host_so_error(sock->real_fd, &real_error, &real_error_len);
            if (err < 0)
                return errno_map();
            if (sock_host_error_is_peer_gone(sock, real_error))
                real_error = 0;
            // SO_ERROR is read-and-clear at the host level: an internal
            // readiness probe (socket_tcp_connect_write_ready, run on every
            // poll/epoll scan of this fd) may have already observed and
            // cleared it before this guest query got here. Fall back to the
            // cached value so a genuine connect failure isn't reported as
            // success. See the fd.h comment on host_connect_error.
            if (real_error == 0 && sock->socket.host_connect_error != 0)
                real_error = sock->socket.host_connect_error;
            sock->socket.host_connect_error = 0;
            socket_error = real_error == 0 ? 0 : -err_map(real_error);
        }
        sockopt_store_value(value, user_value_len, &value_len, &socket_error, sizeof(socket_error));
    } else if (level == SOL_SOCKET_ &&
            (option == SO_PRIORITY_ || option == SO_MARK_ ||
             option == SO_BUSY_POLL_ || option == SO_NO_CHECK_ || option == SO_PREFER_BUSY_POLL_ ||
             option == SO_INCOMING_CPU_)) {
        // The remembered value, as set above. These have no Darwin knob to
        // read back from, so this IS the state.
        dword_t v = 0;
        switch (option) {
            case SO_PRIORITY_: v = sock->socket.so_priority; break;
            case SO_MARK_: v = sock->socket.so_mark; break;
            case SO_BUSY_POLL_: v = sock->socket.so_busy_poll; break;
            case SO_PREFER_BUSY_POLL_: v = sock->socket.so_prefer_busy_poll; break;
            case SO_NO_CHECK_: v = sock->socket.so_no_check; break;
            case SO_INCOMING_CPU_: v = sock->socket.so_incoming_cpu; break;
        }
        sockopt_store_value(value, user_value_len, &value_len, &v, sizeof(v));
    } else if ((level == IPPROTO_IP &&
                (option == IP_MULTICAST_TTL_ || option == IP_MULTICAST_LOOP_)) ||
               (level == IPPROTO_IPV6 &&
                (option == IPV6_MULTICAST_HOPS_ || option == IPV6_MULTICAST_LOOP_))) {
        // setsockopt forwards these to the host, so the host has the answer;
        // only the read side was missing, which left them settable and not
        // readable. Darwin's IPv4 pair are u_char and the IPv6 pair int, while
        // Linux reports an int for all four -- so widen on the way out.
        dword_t out = 0;
        if (level == IPPROTO_IP) {
            unsigned char host_val = 0;
            socklen_t host_len = sizeof(host_val);
            int real_opt = option == IP_MULTICAST_TTL_ ? IP_MULTICAST_TTL : IP_MULTICAST_LOOP;
            if (getsockopt(sock->real_fd, IPPROTO_IP, real_opt, &host_val, &host_len) < 0)
                return errno_map();
            out = host_val;
        } else {
            int host_val = 0;
            socklen_t host_len = sizeof(host_val);
            int real_opt = option == IPV6_MULTICAST_HOPS_ ? IPV6_MULTICAST_HOPS : IPV6_MULTICAST_LOOP;
            if (getsockopt(sock->real_fd, IPPROTO_IPV6, real_opt, &host_val, &host_len) < 0)
                return errno_map();
            out = (dword_t) host_val;
        }
        sockopt_store_value(value, user_value_len, &value_len, &out, sizeof(out));
    } else if (level == IPPROTO_TCP && option == TCP_DEFER_ACCEPT_) {
        dword_t defer_accept = sock->socket.tcp_defer_accept;
        sockopt_store_value(value, user_value_len, &value_len, &defer_accept, sizeof(defer_accept));
    } else if (level == IPPROTO_TCP && option == TCP_MAXSEG_ && sock->socket.tcp_maxseg != 0) {
        dword_t mss = sock->socket.tcp_maxseg;
        sockopt_store_value(value, user_value_len, &value_len, &mss, sizeof(mss));
    } else if (level == IPPROTO_TCP &&
            (option == TCP_SYNCNT_ || option == TCP_LINGER2_ ||
             option == TCP_WINDOW_CLAMP_ || option == TCP_USER_TIMEOUT_ ||
             option == TCP_QUICKACK_)) {
        dword_t v = 0;
        switch (option) {
            // Linux's defaults, so an untouched socket reads back what a
            // Linux one would rather than a bare zero.
            case TCP_SYNCNT_: v = sock->socket.tcp_syncnt ? sock->socket.tcp_syncnt : 6; break;
            case TCP_LINGER2_: v = sock->socket.tcp_linger2 ? sock->socket.tcp_linger2 : 60; break;
            case TCP_WINDOW_CLAMP_: v = sock->socket.tcp_window_clamp; break;
            case TCP_USER_TIMEOUT_: v = sock->socket.tcp_user_timeout; break;
            // QUICKACK is on by default on Linux until something clears it.
            case TCP_QUICKACK_: v = sock->socket.tcp_quickack_set ? sock->socket.tcp_quickack : 1; break;
        }
        sockopt_store_value(value, user_value_len, &value_len, &v, sizeof(v));
    } else if (level == IPPROTO_TCP && option == TCP_FASTOPEN_) {
        dword_t fastopen = sock->socket.tcp_fastopen;
        sockopt_store_value(value, user_value_len, &value_len, &fastopen, sizeof(fastopen));
    } else if (level == IPPROTO_TCP && option == TCP_CONGESTION_) {
        // Linux hands back TCP_CA_NAME_MAX bytes, NUL-padded, not strlen():
        // callers size a 16-byte buffer and use the returned length.
        char ca[16];
        memset(ca, 0, sizeof(ca));
        strncpy(ca, sock->socket.tcp_congestion, sizeof(ca) - 1);
        sockopt_store_value(value, user_value_len, &value_len, ca, sizeof(ca));
#if defined(__APPLE__)
    } else if (level == IPPROTO_TCP && option == TCP_INFO_) {
        // This one's fun. On Linux, the struct is not ABI dependent, so no
        // special handling is needed. On Darwin, the struct is completely
        // different and has a different sockopt name.
        struct tcp_connection_info conn_info;
        socklen_t conn_info_size = sizeof(conn_info);
        int err = getsockopt(sock->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &conn_info, &conn_info_size);
        if (err < 0)
            return errno_map();

        // The possible keys for this table are in netinet/tcp_fsm.h, but that
        // header isn't available on iOS, only macOS.
        static const uint8_t tcp_state_table[] = {
            7, // TCPS_CLOSED
            10, // TCPS_LISTEN
            2, // TCPS_SYN_SENT
            3, // TCPS_SYN_RECEIVED
            1, // TCPS_ESTABLISHED
            8, // TCPS_CLOSE_WAIT
            4, // TCPS_FIN_WAIT_1
            11, // TCPS_CLOSING
            9, // TCPS_LAST_ACK
            5, // TCPS_FIN_WAIT_2
            6, // TCPS_TIME_WAIT
        };
        struct tcp_info_ info = {
            .state = net_stack_connecting(sock) ? 2 : tcp_state_table[sock_darwin_tcp_state(sock, conn_info.tcpi_state)],
            .options = conn_info.tcpi_options,
            .snd_wscale = conn_info.tcpi_snd_wscale,
            .rcv_wscale = conn_info.tcpi_rcv_wscale,

            .rto = conn_info.tcpi_rto * 1000,
            .snd_mss = conn_info.tcpi_maxseg,

            .rtt = conn_info.tcpi_srtt * 1000,
            .rttvar = conn_info.tcpi_rttvar * 1000,
            .snd_ssthresh = conn_info.tcpi_snd_ssthresh,
            .snd_cwnd = conn_info.tcpi_snd_cwnd / conn_info.tcpi_maxseg,

            // https://lkml.org/lkml/2017/4/24/923
            .total_retrans = conn_info.tcpi_txretransmitpackets,
        };
        sockopt_store_value(value, user_value_len, &value_len, &info, sizeof(info));
#endif
    } else {
        // Level before option, and the two failures are different errnos.
        // Linux's ip_getsockopt opens with `if (level != SOL_IP) return
        // -EOPNOTSUPP`, so an unrecognised LEVEL is EOPNOTSUPP on the read
        // side (the write side gives ENOPROTOOPT -- measured, and it really is
        // asymmetric). An unrecognised OPTION at a level that does exist is
        // ENOPROTOOPT either way; EINVAL is for a malformed argument, and
        // probing code treats ENOPROTOOPT as "not available, carry on" while
        // EINVAL is a hard error, so the distinction is load-bearing.
        if (!sock_level_is_known((int) level))
            return _EOPNOTSUPP;
        int real_level = sock_level_to_real(level);
        int real_opt = sock_opt_to_real(option, level);
        if (real_opt < 0)
            return _ENOPROTOOPT;

        socklen_t host_value_len = user_value_len;
        int err = getsockopt(sock->real_fd, real_level, real_opt, value, &host_value_len);
        if (err < 0)
            return errno_map();
        value_len = host_value_len;
        // Normalise the flag options to 0/1. BSD hands back the option's own
        // bit from so_options, so an enabled SO_KEEPALIVE reads as 8 and an
        // enabled TCP_NODELAY as 4; Linux reports 1 for both.
        if (sock_opt_is_boolean(option, level) && value_len == sizeof(int)) {
            int raw;
            memcpy(&raw, value, sizeof(raw));
            int norm = raw != 0;
            memcpy(value, &norm, sizeof(norm));
        }
        // The system's own hop limit, which Linux names.
        if (level == IPPROTO_IPV6 && option == IPV6_UNICAST_HOPS_ && value_len == sizeof(int)) {
            int hops;
            memcpy(&hops, value, sizeof(hops));
            if (hops == -1)
                hops = 64;
            memcpy(value, &hops, sizeof(hops));
        }
    }

    if (user_put(len_addr, value_len))
        return _EFAULT;
    dword_t copy_value_len = user_value_len < value_len ? user_value_len : value_len;
    if (copy_value_len != 0 && user_write(value_addr, value, copy_value_len))
        return _EFAULT;
    return 0;
}

int_t sys_getsockopt_guest(fd_t sock_fd, dword_t level, dword_t option, guest_addr_t value_addr, guest_addr_t len_addr) {
    return sys_getsockopt_guest_abi(sock_fd, level, option, value_addr, len_addr, GUEST_ABI_I386);
}

int_t sys_getsockopt(fd_t sock_fd, dword_t level, dword_t option, addr_t value_addr, dword_t len_addr) {
    return sys_getsockopt_guest(sock_fd, level, option, value_addr, len_addr);
}

int_t sys_getsockopt_amd64(fd_t sock_fd, dword_t level, dword_t option, addr_t value_addr, dword_t len_addr) {
    return sys_getsockopt_guest_abi(sock_fd, level, option, value_addr, len_addr, GUEST_ABI_AMD64);
}

int_t sys_getsockopt_amd64_guest(fd_t sock_fd, dword_t level, dword_t option, guest_addr_t value_addr, guest_addr_t len_addr) {
    return sys_getsockopt_guest_abi(sock_fd, level, option, value_addr, len_addr, GUEST_ABI_AMD64);
}

// ---- descriptors in flight ----
//
// A descriptor sent with SCM_RIGHTS and not yet received is an open file in
// no descriptor table, so RLIMIT_NOFILE does not see it: a program could open
// a file, send it to itself, close its own copy and go round again, and every
// open file is one of the host process's descriptors, which all guests share.
// Linux counts what each user has in flight (user_struct.unix_inflight) and
// refuses a further SCM_RIGHTS message with ETOOMANYREFS while that is more
// than the sender's RLIMIT_NOFILE, CAP_SYS_RESOURCE and CAP_SYS_ADMIN
// excepted (too_many_unix_fds). The count is taken before the new message is
// added, so it can pass the limit by one message's worth.
//
// A parcel is charged when it is complete and released in scm_free, which is
// where every parcel ends: received, dropped with its socket, or expired.
