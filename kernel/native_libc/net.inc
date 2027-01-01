// Part of kernel/native_libc.c, which #includes it here: networking, ancillary data and name resolution.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ---------------------------------------------------------------- networking
//
// AOK's sockets are real host sockets underneath (fs/sock/), so what routing
// through the dispatcher buys is not the traffic -- it is everything around
// it. A socket becomes a GUEST descriptor, which is what makes it work with
// the same close, poll, select, dup and fd table as every other descriptor a
// native program holds; before this a socket() came back as a HOST fd that
// collided with guest fd numbers, so closing one closed something else.
//
// Nothing here can be passed through unchanged. Darwin's AF_INET6 is 30 and
// the guest's is 10; Darwin's SOL_SOCKET is 0xffff and the guest's is 1; every
// SO_ and MSG_ constant is renumbered; and a sockaddr carries a length byte on
// Darwin where the guest has a 16-bit family. Getting any of those wrong is
// silent -- a bind to the wrong family, an option set on the wrong level -- so
// each is a table with the guest values written out.

// Guest (Linux) constants. Spelled as literals because these are the ABI the
// syscall layer speaks, not values this build's headers would agree with.
#define NLIBC_AF_UNIX_   1
#define NLIBC_AF_INET_   2
#define NLIBC_AF_INET6_  10
#define NLIBC_SOL_SOCKET_ 1

static const struct nlibc_signalmap nlibc_families[] = {
    { AF_UNIX, NLIBC_AF_UNIX_ }, { AF_INET, NLIBC_AF_INET_ },
    { AF_INET6, NLIBC_AF_INET6_ },
};

static int nlibc_family_to_guest(int host_family) {
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_families); i++)
        if (nlibc_families[i].host == host_family)
            return nlibc_families[i].guest;
    return -1;
}

// SOCK_STREAM/DGRAM/RAW/SEQPACKET are 1/2/3/5 on both sides; only the two
// flags ORed into the type differ.
static const struct nlibc_flagmap nlibc_sock_type_flags[] = {
    // Darwin has no SOCK_NONBLOCK/SOCK_CLOEXEC of its own -- they are Linux
    // extensions -- so the host side uses the values Linux gave them, which
    // is what a program written against Linux would have passed anyway.
    { 0x800, 0x800 },     // SOCK_NONBLOCK
    { 0x80000, 0x80000 }, // SOCK_CLOEXEC
};

static const struct nlibc_flagmap nlibc_msg_flags[] = {
    { MSG_OOB, 0x1 }, { MSG_PEEK, 0x2 }, { MSG_DONTROUTE, 0x4 },
    { MSG_CTRUNC, 0x8 }, { MSG_TRUNC, 0x20 }, { MSG_DONTWAIT, 0x40 },
    { MSG_EOR, 0x80 }, { MSG_WAITALL, 0x100 },
};

// SOL_SOCKET options. Everything else (IPPROTO_IP/TCP/IPV6 levels and their
// options) happens to share numbers between the two, so only this level needs
// a table.
static const struct nlibc_signalmap nlibc_sock_opts[] = {
    { SO_DEBUG, 1 },      { SO_REUSEADDR, 2 },  { SO_TYPE, 3 },
    { SO_ERROR, 4 },      { SO_DONTROUTE, 5 },  { SO_BROADCAST, 6 },
    { SO_SNDBUF, 7 },     { SO_RCVBUF, 8 },     { SO_KEEPALIVE, 9 },
    { SO_OOBINLINE, 10 }, { SO_LINGER, 13 },    { SO_REUSEPORT, 15 },
    { SO_RCVLOWAT, 18 },  { SO_SNDLOWAT, 19 },  { SO_RCVTIMEO, 20 },
    { SO_SNDTIMEO, 21 },
};

// The guest's sockaddrs. Same sizes as Darwin's, different heads: Darwin
// spends its first byte on sa_len, the guest gives the family a full 16 bits.
struct nlibc_sockaddr_in { uint16_t family; uint16_t port; uint32_t addr; uint8_t zero[8]; };
struct nlibc_sockaddr_in6 { uint16_t family; uint16_t port; uint32_t flowinfo;
                            uint8_t addr[16]; uint32_t scope_id; };
struct nlibc_sockaddr_un { uint16_t family; char path[108]; };

// Host sockaddr -> guest. Returns the guest length, or a negative errno.
static ssize_t nlibc_sockaddr_to_guest(const void *host, socklen_t host_len,
        void *out, size_t out_size) {
    const struct sockaddr *sa = host;
    if (host == NULL || host_len < (socklen_t) sizeof(sa->sa_family))
        return _EINVAL;
    switch (sa->sa_family) {
        case AF_INET: {
            const struct sockaddr_in *in = host;
            if (out_size < sizeof(struct nlibc_sockaddr_in))
                return _EINVAL;
            struct nlibc_sockaddr_in *g = out;
            memset(g, 0, sizeof(*g));
            g->family = NLIBC_AF_INET_;
            g->port = in->sin_port;             // already network order
            g->addr = in->sin_addr.s_addr;
            return sizeof(*g);
        }
        case AF_INET6: {
            const struct sockaddr_in6 *in6 = host;
            if (out_size < sizeof(struct nlibc_sockaddr_in6))
                return _EINVAL;
            struct nlibc_sockaddr_in6 *g = out;
            memset(g, 0, sizeof(*g));
            g->family = NLIBC_AF_INET6_;
            g->port = in6->sin6_port;
            g->flowinfo = in6->sin6_flowinfo;
            memcpy(g->addr, &in6->sin6_addr, sizeof(g->addr));
            g->scope_id = in6->sin6_scope_id;
            return sizeof(*g);
        }
        case AF_UNIX: {
            const struct sockaddr_un *un = host;
            if (out_size < sizeof(struct nlibc_sockaddr_un))
                return _EINVAL;
            struct nlibc_sockaddr_un *g = out;
            memset(g, 0, sizeof(*g));
            g->family = NLIBC_AF_UNIX_;
            // Darwin's sun_path is 104 bytes against the guest's 108, so the
            // copy is bounded by the smaller of the two rather than either.
            size_t path_max = sizeof(un->sun_path) < sizeof(g->path) ?
                    sizeof(un->sun_path) : sizeof(g->path) - 1;
            memcpy(g->path, un->sun_path, path_max);
            return (ssize_t) (offsetof(struct nlibc_sockaddr_un, path) +
                    strnlen(g->path, sizeof(g->path) - 1) + 1);
        }
        default:
            return _EAFNOSUPPORT;
    }
}

// Guest sockaddr -> host. Returns the host length, or a negative errno.
static ssize_t nlibc_sockaddr_to_host(const void *guest, size_t guest_len,
        void *out, size_t out_size) {
    uint16_t family;
    if (guest_len < sizeof(family))
        return _EINVAL;
    memcpy(&family, guest, sizeof(family));
    switch (family) {
        case NLIBC_AF_INET_: {
            if (guest_len < sizeof(struct nlibc_sockaddr_in) ||
                    out_size < sizeof(struct sockaddr_in))
                return _EINVAL;
            const struct nlibc_sockaddr_in *g = guest;
            struct sockaddr_in *in = out;
            memset(in, 0, sizeof(*in));
#if !defined(__linux__)   // BSD-only sockaddr length field
            in->sin_len = sizeof(*in);
#endif
            in->sin_family = AF_INET;
            in->sin_port = g->port;
            in->sin_addr.s_addr = g->addr;
            return sizeof(*in);
        }
        case NLIBC_AF_INET6_: {
            if (guest_len < sizeof(struct nlibc_sockaddr_in6) ||
                    out_size < sizeof(struct sockaddr_in6))
                return _EINVAL;
            const struct nlibc_sockaddr_in6 *g = guest;
            struct sockaddr_in6 *in6 = out;
            memset(in6, 0, sizeof(*in6));
#if !defined(__linux__)   // BSD-only sockaddr length field
            in6->sin6_len = sizeof(*in6);
#endif
            in6->sin6_family = AF_INET6;
            in6->sin6_port = g->port;
            in6->sin6_flowinfo = g->flowinfo;
            memcpy(&in6->sin6_addr, g->addr, sizeof(g->addr));
            in6->sin6_scope_id = g->scope_id;
            return sizeof(*in6);
        }
        case NLIBC_AF_UNIX_: {
            if (out_size < sizeof(struct sockaddr_un))
                return _EINVAL;
            const struct nlibc_sockaddr_un *g = guest;
            struct sockaddr_un *un = out;
            memset(un, 0, sizeof(*un));
#if !defined(__linux__)   // BSD-only sockaddr length field
            un->sun_len = sizeof(*un);
#endif
            un->sun_family = AF_UNIX;
            size_t avail = guest_len > offsetof(struct nlibc_sockaddr_un, path) ?
                    guest_len - offsetof(struct nlibc_sockaddr_un, path) : 0;
            if (avail > sizeof(un->sun_path) - 1)
                avail = sizeof(un->sun_path) - 1;
            memcpy(un->sun_path, g->path, avail);
            return sizeof(*un);
        }
        default:
            return _EAFNOSUPPORT;
    }
}

int nlibc_socket(int domain, int type, int protocol) {
    int guest_domain = nlibc_family_to_guest(domain);
    if (guest_domain < 0)
        return nlibc_fail(_EAFNOSUPPORT);
    // The type's low bits are the socket kind, which both sides number alike.
    int guest_type = (type & 0xf) | (int) nlibc_flags_to_guest((unsigned long) type,
            nlibc_sock_type_flags, NLIBC_MAP_COUNT(nlibc_sock_type_flags));
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_socket, guest_domain,
            guest_type, protocol));
}

// A socketpair of HOST descriptors is the pipe() problem again, and it was
// live: config.h leaves USE_PIPES undefined, so sftp.c, scp.c and
// sshconnect.c's ProxyUseFdpass all take this branch rather than the pipe one.
// The two host fds were stored as a channel's in/out and then handed to the
// routed dup2/read/write/close, which read them as GUEST fd numbers.
//
// Today nlibc_fork's ENOSYS on the very next statement caps the damage at a
// leaked pair of host descriptors per attempt. That is exactly the shape that
// makes a runtime check useless -- "scp fails at fork either way" -- and the
// leak happens before the failure.
int nlibc_socketpair(int domain, int type, int protocol, int fds[2]) {
    NATIVE_FRAME;
    if (fds == NULL)
        return nlibc_fail(_EFAULT);
    int guest_domain = nlibc_family_to_guest(domain);
    if (guest_domain < 0)
        return nlibc_fail(_EAFNOSUPPORT);
    int guest_type = (type & 0xf) | (int) nlibc_flags_to_guest((unsigned long) type,
            nlibc_sock_type_flags, NLIBC_MAP_COUNT(nlibc_sock_type_flags));
    guest_addr_t guest_fds = native_scratch_alloc(2 * sizeof(dword_t));
    if (guest_fds == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_socketpair, guest_domain, guest_type,
            protocol, guest_fds);
    if (res < 0)
        return nlibc_fail((int) res);
    dword_t out[2] = {0, 0};
    if (native_scratch_get(out, guest_fds, sizeof(out)) < 0)
        return nlibc_fail(_EFAULT);
    fds[0] = (int) out[0];
    fds[1] = (int) out[1];
    return 0;
}

// bind and connect differ only in which syscall they issue.
static int nlibc_bind_or_connect(unsigned num, int fd_no, const void *addr, socklen_t len) {
    NATIVE_FRAME;
    char guest_addr[sizeof(struct nlibc_sockaddr_un)];
    ssize_t guest_len = nlibc_sockaddr_to_guest(addr, len, guest_addr, sizeof(guest_addr));
    if (guest_len < 0)
        return nlibc_fail((int) guest_len);
    guest_addr_t scratch = native_scratch_put(guest_addr, (size_t) guest_len);
    if (scratch == 0)
        return nlibc_fail(_ENOMEM);
    return (int) nlibc_ret(native_syscall(num, fd_no, scratch, guest_len));
}

int nlibc_bind(int fd_no, const void *addr, socklen_t len) {
    return nlibc_bind_or_connect(NATIVE_SYS_bind, fd_no, addr, len);
}
int nlibc_connect(int fd_no, const void *addr, socklen_t len) {
    return nlibc_bind_or_connect(NATIVE_SYS_connect, fd_no, addr, len);
}
int nlibc_listen(int fd_no, int backlog) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_listen, fd_no, backlog));
}

// accept/getsockname/getpeername all hand back an address the same way.
static int nlibc_accept_common(unsigned num, int fd_no, void *addr, socklen_t *len) {
    NATIVE_FRAME;
    guest_addr_t guest_sa = 0, guest_salen = 0;
    if (addr != NULL && len != NULL) {
        guest_sa = native_scratch_alloc(sizeof(struct nlibc_sockaddr_un));
        dword_t size = sizeof(struct nlibc_sockaddr_un);
        guest_salen = native_scratch_put(&size, sizeof(size));
        if (guest_sa == 0 || guest_salen == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(num, fd_no, guest_sa, guest_salen);
    // An accept that found nothing waiting has drained the listener.
    if (num == NATIVE_SYS_accept)
        nlibc_note_io(fd_no, res, 0, false);
    if (res < 0)
        return nlibc_fail((int) res);
    if (guest_sa != 0) {
        dword_t got = 0;
        char raw[sizeof(struct nlibc_sockaddr_un)];
        if (native_scratch_get(&got, guest_salen, sizeof(got)) < 0 ||
                native_scratch_get(raw, guest_sa, sizeof(raw)) < 0)
            return nlibc_fail(_EFAULT);
        char host_addr[sizeof(struct sockaddr_un)];
        ssize_t host_len = nlibc_sockaddr_to_host(raw, got, host_addr, sizeof(host_addr));
        if (host_len < 0)
            return nlibc_fail((int) host_len);
        if ((socklen_t) host_len > *len)
            host_len = *len;
        memcpy(addr, host_addr, (size_t) host_len);
        *len = (socklen_t) host_len;
    }
    return (int) res;
}

int nlibc_accept(int fd_no, void *addr, socklen_t *len) {
    return nlibc_accept_common(NATIVE_SYS_accept, fd_no, addr, len);
}
int nlibc_getsockname(int fd_no, void *addr, socklen_t *len) {
    return nlibc_accept_common(NATIVE_SYS_getsockname, fd_no, addr, len);
}
int nlibc_getpeername(int fd_no, void *addr, socklen_t *len) {
    return nlibc_accept_common(NATIVE_SYS_getpeername, fd_no, addr, len);
}

static dword_t nlibc_msg_to_guest(int flags) {
    return nlibc_flags_to_guest((unsigned long) flags, nlibc_msg_flags,
            NLIBC_MAP_COUNT(nlibc_msg_flags));
}

ssize_t nlibc_sendto(int fd_no, const void *buf, size_t len, int flags,
        const void *addr, socklen_t addrlen) {
    NATIVE_FRAME;
    guest_addr_t guest_buf = native_scratch_put(buf, len);
    if (guest_buf == 0 && len > 0)
        return nlibc_fail(_ENOMEM);
    guest_addr_t guest_sa = 0;
    ssize_t guest_salen = 0;
    if (addr != NULL) {
        char raw[sizeof(struct nlibc_sockaddr_un)];
        guest_salen = nlibc_sockaddr_to_guest(addr, addrlen, raw, sizeof(raw));
        if (guest_salen < 0)
            return nlibc_fail((int) guest_salen);
        guest_sa = native_scratch_put(raw, (size_t) guest_salen);
        if (guest_sa == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_sendto, fd_no, guest_buf, len,
            nlibc_msg_to_guest(flags), guest_sa, guest_salen);
    nlibc_note_io(fd_no, res, len, true);
    return nlibc_ret(res);
}

ssize_t nlibc_send(int fd_no, const void *buf, size_t len, int flags) {
    return nlibc_sendto(fd_no, buf, len, flags, NULL, 0);
}

ssize_t nlibc_recvfrom(int fd_no, void *buf, size_t len, int flags,
        void *addr, socklen_t *addrlen) {
    NATIVE_FRAME;
    guest_addr_t guest_buf = native_scratch_alloc(len);
    if (guest_buf == 0 && len > 0)
        return nlibc_fail(_ENOMEM);
    guest_addr_t guest_sa = 0, guest_salen = 0;
    if (addr != NULL && addrlen != NULL) {
        guest_sa = native_scratch_alloc(sizeof(struct nlibc_sockaddr_un));
        dword_t size = sizeof(struct nlibc_sockaddr_un);
        guest_salen = native_scratch_put(&size, sizeof(size));
        if (guest_sa == 0 || guest_salen == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_recvfrom, fd_no, guest_buf, len,
            nlibc_msg_to_guest(flags), guest_sa, guest_salen);
    nlibc_note_io(fd_no, res, len, false);
    if (res < 0)
        return nlibc_fail((int) res);
    if (res > 0 && native_scratch_get(buf, guest_buf, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    if (guest_sa != 0) {
        dword_t got = 0;
        char raw[sizeof(struct nlibc_sockaddr_un)];
        if (native_scratch_get(&got, guest_salen, sizeof(got)) < 0 ||
                native_scratch_get(raw, guest_sa, sizeof(raw)) < 0)
            return nlibc_fail(_EFAULT);
        char host_addr[sizeof(struct sockaddr_un)];
        ssize_t host_len = nlibc_sockaddr_to_host(raw, got, host_addr, sizeof(host_addr));
        if (host_len > 0) {
            if ((socklen_t) host_len > *addrlen)
                host_len = *addrlen;
            memcpy(addr, host_addr, (size_t) host_len);
            *addrlen = (socklen_t) host_len;
        }
    }
    return (ssize_t) res;
}

ssize_t nlibc_recv(int fd_no, void *buf, size_t len, int flags) {
    return nlibc_recvfrom(fd_no, buf, len, flags, NULL, NULL);
}

int nlibc_shutdown(int fd_no, int how) {
    // SHUT_RD/WR/RDWR are 0/1/2 on both sides.
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_shutdown, fd_no, how));
}

// ------------------------------------------ messages with ancillary data
//
// sendmsg/recvmsg exist here for one reason: SCM_RIGHTS. OpenSSH's
// monitor_fdpass.c passes descriptors over the mux socket (mux.c, sshconnect.c
// ProxyUseFdpass), and every part of that is the guest's -- the socket is a
// guest fd, the descriptors INSIDE the cmsg are guest fd numbers, and the
// cmsghdr the kernel expects is the guest's, whose length field is 64 bits
// where Darwin's is 32. Left to the host, mux_client_request_session reported
// "mm_send_fd: sendmsg: Bad file descriptor" and multiplexing did not work at
// all; the alternative, succeeding against a host descriptor with the same
// number, would have been worse.
//
// Two simplifications, both deliberate:
//
//  - The iovec is FLATTENED to a single element. Scatter/gather is a delivery
//    convenience, not a wire property: a stream is a stream and a datagram is
//    one contiguous chunk either way, and the shim already has to copy through
//    guest scratch, so the gather happens during a copy that was happening
//    anyway. It also means one guest iovec to marshal instead of n.
//  - Only SOL_SOCKET/SCM_RIGHTS control messages are handled. Anything else is
//    refused with EOPNOTSUPP rather than forwarded with a level and type that
//    mean something different on the far side. Silently dropping ancillary data
//    is the failure mode this whole file exists to avoid.
#define NLIBC_SCM_RIGHTS_ 1

// The guest's shapes, written out for both widths. asm-generic is what a native
// caller normally speaks, but sendmsg and recvmsg are marked "// ABI" in
// native_syscall_nums.h -- their handlers read the struct according to the
// CALLING TASK's abi -- so a 32-bit guest gets the 32-bit layout, exactly as
// nlibc_getrusage branches for the same reason.
struct nlibc_guest_msghdr64 {
    qword_t name; dword_t namelen; dword_t pad0;
    qword_t iov; qword_t iovlen;
    qword_t control; qword_t controllen;
    dword_t flags; dword_t pad1;
};
struct nlibc_guest_msghdr32 {
    dword_t name, namelen, iov, iovlen, control, controllen, flags;
};
struct nlibc_guest_iovec64 { qword_t base, len; };
struct nlibc_guest_iovec32 { dword_t base, len; };
struct nlibc_guest_cmsghdr64 { qword_t len; dword_t level, type; };
struct nlibc_guest_cmsghdr32 { dword_t len, level, type; };
_Static_assert(sizeof(struct nlibc_guest_msghdr64) == 56, "guest msghdr, 64-bit");
_Static_assert(sizeof(struct nlibc_guest_msghdr32) == 28, "guest msghdr, 32-bit");

// CMSG_ALIGN, whose unit is the guest's `long` rather than the host's.
static size_t nlibc_cmsg_align(size_t n, bool w64) {
    return w64 ? ((n + 7) & ~(size_t) 7) : ((n + 3) & ~(size_t) 3);
}
static size_t nlibc_cmsg_hdr_size(bool w64) {
    return w64 ? sizeof(struct nlibc_guest_cmsghdr64)
               : sizeof(struct nlibc_guest_cmsghdr32);
}

// Total bytes across an iovec, or -1 for a vector the caller got wrong.
static ssize_t nlibc_iov_total(const struct iovec *iov, int count) {
    if (count < 0 || (count > 0 && iov == NULL))
        return -1;
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len > 0 && iov[i].iov_base == NULL)
            return -1;
        total += iov[i].iov_len;
    }
    return (ssize_t) total;
}

// Lay a guest msghdr into `raw` for whichever width the task speaks, and report
// how many bytes of it are meaningful.
static size_t nlibc_put_guest_msghdr(void *raw, bool w64, guest_addr_t name,
        size_t namelen, guest_addr_t iov, size_t iovlen,
        guest_addr_t control, size_t controllen) {
    if (w64) {
        struct nlibc_guest_msghdr64 *h = raw;
        memset(h, 0, sizeof(*h));
        h->name = name; h->namelen = (dword_t) namelen;
        h->iov = iov;   h->iovlen = iovlen;
        h->control = control; h->controllen = controllen;
        return sizeof(*h);
    }
    struct nlibc_guest_msghdr32 *h = raw;
    memset(h, 0, sizeof(*h));
    h->name = (dword_t) name; h->namelen = (dword_t) namelen;
    h->iov = (dword_t) iov;   h->iovlen = (dword_t) iovlen;
    h->control = (dword_t) control; h->controllen = (dword_t) controllen;
    return sizeof(*h);
}

// (For nlibc_note_io: how much a sendmsg or recvmsg asked for.)
static size_t nlibc_msg_iov_total(const struct msghdr *msg) {
    size_t total = 0;
    for (int i = 0; msg->msg_iov != NULL && i < (int) msg->msg_iovlen; i++)
        total += msg->msg_iov[i].iov_len;
    return total;
}

ssize_t nlibc_sendmsg(int fd_no, const struct msghdr *msg, int flags) {
    NATIVE_FRAME;
    if (msg == NULL)
        return nlibc_fail(_EFAULT);
    bool w64 = guest_abi_is_64bit(current->abi);

    guest_addr_t guest_name = 0;
    size_t guest_namelen = 0;
    if (msg->msg_name != NULL && msg->msg_namelen > 0) {
        char addr[sizeof(struct nlibc_sockaddr_un)];
        ssize_t n = nlibc_sockaddr_to_guest(msg->msg_name, msg->msg_namelen,
                addr, sizeof(addr));
        if (n < 0)
            return nlibc_fail((int) n);
        guest_name = native_scratch_put(addr, (size_t) n);
        if (guest_name == 0)
            return nlibc_fail(_ENOMEM);
        guest_namelen = (size_t) n;
    }

    ssize_t total = nlibc_iov_total(msg->msg_iov, msg->msg_iovlen);
    if (total < 0)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_data = 0;
    if (total > 0) {
        char *flat = malloc((size_t) total);
        if (flat == NULL)
            return nlibc_fail(_ENOMEM);
        size_t at = 0;
        for (int i = 0; i < (int) msg->msg_iovlen; i++) {
            memcpy(flat + at, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
            at += msg->msg_iov[i].iov_len;
        }
        guest_data = native_scratch_put(flat, (size_t) total);
        free(flat);
        if (guest_data == 0)
            return nlibc_fail(_ENOMEM);
    }
    char iov_raw[sizeof(struct nlibc_guest_iovec64)];
    size_t iov_size;
    if (w64) {
        struct nlibc_guest_iovec64 v = { guest_data, (qword_t) total };
        memcpy(iov_raw, &v, iov_size = sizeof(v));
    } else {
        struct nlibc_guest_iovec32 v = { (dword_t) guest_data, (dword_t) total };
        memcpy(iov_raw, &v, iov_size = sizeof(v));
    }
    guest_addr_t guest_iov = native_scratch_put(iov_raw, iov_size);
    if (guest_iov == 0)
        return nlibc_fail(_ENOMEM);

    // The control block, rebuilt rather than copied: Darwin's cmsghdr is
    // {u32 len, int level, int type} aligned to 4, the guest's 64-bit one is
    // {u64 len, int level, int type} aligned to 8, and the level and type
    // numbers differ as well (Darwin's SOL_SOCKET is 0xffff).
    uint8_t cbuf[512];
    size_t clen = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR((struct msghdr *) msg); c != NULL;
            c = CMSG_NXTHDR((struct msghdr *) msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            return nlibc_fail(_EOPNOTSUPP);
        size_t payload = c->cmsg_len - CMSG_LEN(0);
        size_t hdr = nlibc_cmsg_hdr_size(w64);
        size_t need = hdr + payload;
        if (clen + nlibc_cmsg_align(need, w64) > sizeof(cbuf))
            return nlibc_fail(_EMSGSIZE);
        memset(cbuf + clen, 0, nlibc_cmsg_align(need, w64));
        if (w64) {
            struct nlibc_guest_cmsghdr64 h = { need, NLIBC_SOL_SOCKET_,
                                               NLIBC_SCM_RIGHTS_ };
            memcpy(cbuf + clen, &h, sizeof(h));
        } else {
            struct nlibc_guest_cmsghdr32 h = { (dword_t) need, NLIBC_SOL_SOCKET_,
                                               NLIBC_SCM_RIGHTS_ };
            memcpy(cbuf + clen, &h, sizeof(h));
        }
        // The descriptors travel as-is: an fd a native program holds IS a guest
        // fd, which is the whole point of routing socket() and open().
        memcpy(cbuf + clen + hdr, CMSG_DATA(c), payload);
        clen += nlibc_cmsg_align(need, w64);
    }
    guest_addr_t guest_control = 0;
    if (clen > 0) {
        guest_control = native_scratch_put(cbuf, clen);
        if (guest_control == 0)
            return nlibc_fail(_ENOMEM);
    }

    char hdr_raw[sizeof(struct nlibc_guest_msghdr64)];
    size_t hdr_size = nlibc_put_guest_msghdr(hdr_raw, w64, guest_name,
            guest_namelen, guest_iov, 1, guest_control, clen);
    guest_addr_t guest_msg = native_scratch_put(hdr_raw, hdr_size);
    if (guest_msg == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t sent = native_syscall(NATIVE_SYS_sendmsg, fd_no, guest_msg,
            nlibc_msg_to_guest(flags));
    nlibc_note_io(fd_no, sent, nlibc_msg_iov_total(msg), true);
    return (ssize_t) nlibc_ret(sent);
}

ssize_t nlibc_recvmsg(int fd_no, struct msghdr *msg, int flags) {
    NATIVE_FRAME;
    if (msg == NULL)
        return nlibc_fail(_EFAULT);
    bool w64 = guest_abi_is_64bit(current->abi);

    ssize_t total = nlibc_iov_total(msg->msg_iov, msg->msg_iovlen);
    if (total < 0)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_data = 0;
    if (total > 0) {
        guest_data = native_scratch_alloc((size_t) total);
        if (guest_data == 0)
            return nlibc_fail(_ENOMEM);
    }
    char iov_raw[sizeof(struct nlibc_guest_iovec64)];
    size_t iov_size;
    if (w64) {
        struct nlibc_guest_iovec64 v = { guest_data, (qword_t) total };
        memcpy(iov_raw, &v, iov_size = sizeof(v));
    } else {
        struct nlibc_guest_iovec32 v = { (dword_t) guest_data, (dword_t) total };
        memcpy(iov_raw, &v, iov_size = sizeof(v));
    }
    guest_addr_t guest_iov = native_scratch_put(iov_raw, iov_size);
    if (guest_iov == 0)
        return nlibc_fail(_ENOMEM);

    guest_addr_t guest_name = 0;
    size_t guest_namelen = 0;
    if (msg->msg_name != NULL && msg->msg_namelen > 0) {
        guest_namelen = sizeof(struct nlibc_sockaddr_un);
        guest_name = native_scratch_alloc(guest_namelen);
        if (guest_name == 0)
            return nlibc_fail(_ENOMEM);
    }

    // Room for the guest's control block, which is BIGGER than the caller's:
    // its cmsghdr is 16 bytes against Darwin's 12 and it aligns to 8 rather
    // than 4, so a buffer sized like the caller's could truncate a parcel that
    // would have fit. Sizing generously here costs scratch and nothing else --
    // what the caller asked for still bounds what is copied back.
    guest_addr_t guest_control = 0;
    size_t guest_controllen = 0;
    if (msg->msg_control != NULL && msg->msg_controllen > 0) {
        guest_controllen = (size_t) msg->msg_controllen * 2 + 64;
        guest_control = native_scratch_alloc(guest_controllen);
        if (guest_control == 0)
            return nlibc_fail(_ENOMEM);
    }

    char hdr_raw[sizeof(struct nlibc_guest_msghdr64)];
    size_t hdr_size = nlibc_put_guest_msghdr(hdr_raw, w64, guest_name,
            guest_namelen, guest_iov, 1, guest_control, guest_controllen);
    guest_addr_t guest_msg = native_scratch_put(hdr_raw, hdr_size);
    if (guest_msg == 0)
        return nlibc_fail(_ENOMEM);

    sqword_t res = native_syscall(NATIVE_SYS_recvmsg, fd_no, guest_msg,
            nlibc_msg_to_guest(flags));
    nlibc_note_io(fd_no, res, nlibc_msg_iov_total(msg), false);
    if (res < 0)
        return nlibc_fail((int) res);

    // What came back: the kernel writes namelen, controllen and flags into the
    // header it was given.
    if (native_scratch_get(hdr_raw, guest_msg, hdr_size) < 0)
        return nlibc_fail(_EFAULT);
    size_t got_namelen, got_controllen;
    dword_t got_flags;
    if (w64) {
        struct nlibc_guest_msghdr64 *h = (void *) hdr_raw;
        got_namelen = h->namelen; got_controllen = h->controllen;
        got_flags = h->flags;
    } else {
        struct nlibc_guest_msghdr32 *h = (void *) hdr_raw;
        got_namelen = h->namelen; got_controllen = h->controllen;
        got_flags = h->flags;
    }

    if (res > 0) {
        char *flat = malloc((size_t) res);
        if (flat == NULL)
            return nlibc_fail(_ENOMEM);
        if (native_scratch_get(flat, guest_data, (size_t) res) < 0) {
            free(flat);
            return nlibc_fail(_EFAULT);
        }
        size_t at = 0;
        for (int i = 0; i < (int) msg->msg_iovlen && at < (size_t) res; i++) {
            size_t take = msg->msg_iov[i].iov_len;
            if (take > (size_t) res - at)
                take = (size_t) res - at;
            memcpy(msg->msg_iov[i].iov_base, flat + at, take);
            at += take;
        }
        free(flat);
    }

    if (guest_name != 0 && got_namelen > 0) {
        char raw[sizeof(struct nlibc_sockaddr_un)];
        if (native_scratch_get(raw, guest_name, sizeof(raw)) < 0)
            return nlibc_fail(_EFAULT);
        char host_addr[sizeof(struct sockaddr_un)];
        ssize_t host_len = nlibc_sockaddr_to_host(raw, got_namelen,
                host_addr, sizeof(host_addr));
        if (host_len < 0)
            return nlibc_fail((int) host_len);
        if ((socklen_t) host_len > msg->msg_namelen)
            host_len = msg->msg_namelen;
        memcpy(msg->msg_name, host_addr, (size_t) host_len);
        msg->msg_namelen = (socklen_t) host_len;
    } else if (msg->msg_name != NULL) {
        msg->msg_namelen = 0;
    }

    msg->msg_flags = (int) nlibc_flags_to_host(got_flags, nlibc_msg_flags,
            NLIBC_MAP_COUNT(nlibc_msg_flags));

    if (msg->msg_control != NULL) {
        size_t written = 0;
        if (got_controllen > 0) {
            uint8_t cbuf[512];
            size_t take = got_controllen < sizeof(cbuf) ? got_controllen : sizeof(cbuf);
            // More ancillary data than this staging buffer holds is truncation,
            // and the caller has to be told so -- a parcel quietly dropped is
            // descriptors quietly lost.
            if (take < got_controllen)
                msg->msg_flags |= MSG_CTRUNC;
            if (native_scratch_get(cbuf, guest_control, take) < 0)
                return nlibc_fail(_EFAULT);
            size_t hdr = nlibc_cmsg_hdr_size(w64);
            for (size_t at = 0; at + hdr <= take; ) {
                size_t len, level, type;
                if (w64) {
                    struct nlibc_guest_cmsghdr64 h;
                    memcpy(&h, cbuf + at, sizeof(h));
                    len = (size_t) h.len; level = h.level; type = h.type;
                } else {
                    struct nlibc_guest_cmsghdr32 h;
                    memcpy(&h, cbuf + at, sizeof(h));
                    len = h.len; level = h.level; type = h.type;
                }
                if (len < hdr || at + len > take)
                    break;
                size_t payload = len - hdr;
                // Anything that is not SCM_RIGHTS is dropped rather than
                // mistranslated -- and the caller is told, through MSG_CTRUNC,
                // that its control buffer does not hold everything that came.
                if (level != (size_t) NLIBC_SOL_SOCKET_ ||
                        type != (size_t) NLIBC_SCM_RIGHTS_ ||
                        written + CMSG_SPACE(payload) > msg->msg_controllen) {
                    msg->msg_flags |= MSG_CTRUNC;
                } else {
                    struct cmsghdr *out = (struct cmsghdr *)
                            ((uint8_t *) msg->msg_control + written);
                    out->cmsg_len = CMSG_LEN(payload);
                    out->cmsg_level = SOL_SOCKET;
                    out->cmsg_type = SCM_RIGHTS;
                    memcpy(CMSG_DATA(out), cbuf + at + hdr, payload);
                    written += CMSG_SPACE(payload);
                }
                at += nlibc_cmsg_align(len, w64);
            }
        }
        msg->msg_controllen = (socklen_t) written;
    }
    return (ssize_t) res;
}

// The LEVELS other than SOL_SOCKET are IPPROTO_ numbers, which agree. The
// OPTIONS under them do not, and that is worse than it sounds: Darwin's IP_TOS
// is 3 where the guest's is 1, and the guest's 3 is IP_HDRINCL -- so passing
// the number through does not simply fail, it asks for a different option on a
// socket that has no business with it. ssh sets IP_TOS on every connection
// (IPQoS, interactive and bulk) and that is where the two "setsockopt socket 3
// IP_TOS 184: Invalid argument" lines per connection came from.
//
// Only what a native program actually reaches for is listed; anything absent
// is refused with ENOPROTOOPT rather than guessed at, since a wrong guess here
// is silent.
static const struct nlibc_signalmap nlibc_ip_opts[] = {
    { IP_TOS, 1 },            { IP_TTL, 2 },            { IP_HDRINCL, 3 },
    { IP_RETOPTS, 7 },        { IP_RECVTTL, 12 },       { IP_RECVTOS, 13 },
    { IP_MULTICAST_IF, 32 },  { IP_MULTICAST_TTL, 33 }, { IP_MULTICAST_LOOP, 34 },
    { IP_ADD_MEMBERSHIP, 35 },{ IP_DROP_MEMBERSHIP, 36 },
#ifdef IP_RECVPKTINFO
    { IP_RECVPKTINFO, 8 },    // the guest's IP_PKTINFO
#endif
};

static const struct nlibc_signalmap nlibc_ipv6_opts[] = {
    { IPV6_UNICAST_HOPS, 16 },   { IPV6_MULTICAST_IF, 17 },
    { IPV6_MULTICAST_HOPS, 18 }, { IPV6_MULTICAST_LOOP, 19 },
    { IPV6_JOIN_GROUP, 20 },     { IPV6_LEAVE_GROUP, 21 },
    { IPV6_V6ONLY, 26 },         { IPV6_TCLASS, 67 },
};

static int nlibc_sockopt_to_guest(int level, int option, int *guest_level) {
    *guest_level = level;
    const struct nlibc_signalmap *map = NULL;
    size_t n = 0;
    if (level == SOL_SOCKET) {
        *guest_level = NLIBC_SOL_SOCKET_;
        map = nlibc_sock_opts; n = NLIBC_MAP_COUNT(nlibc_sock_opts);
    } else if (level == IPPROTO_IP) {
        map = nlibc_ip_opts; n = NLIBC_MAP_COUNT(nlibc_ip_opts);
    } else if (level == IPPROTO_IPV6) {
        map = nlibc_ipv6_opts; n = NLIBC_MAP_COUNT(nlibc_ipv6_opts);
    } else {
        // IPPROTO_TCP's TCP_NODELAY and TCP_MAXSEG are 1 and 2 on both sides,
        // and those are the only ones reached today.
        return option;
    }
    for (size_t i = 0; i < n; i++)
        if (map[i].host == option)
            return map[i].guest;
    return -1;
}

// Darwin's sendfile is not Linux's with the arguments shuffled: it takes the
// byte count in/out through a pointer, puts the source first, and returns 0 or
// -1 rather than a count. Unrouted it would have copied a HOST file into a
// HOST socket, which is why it is translated rather than passed through.
//
// The guest's sendfile64 wants the offset by pointer and answers with the
// count, so both halves of the shape change here.
int nlibc_sendfile(int in_fd, int out_fd, off_t offset, off_t *len,
                   void *hdtr, int flags) {
    NATIVE_FRAME;
    (void) flags;
    // sf_hdtr prepends and appends caller buffers around the file. Nothing
    // reaches this with one, and quietly dropping the headers would send a
    // truncated message, so it is refused.
    if (hdtr != NULL)
        return nlibc_fail(_ENOSYS);
    if (len == NULL)
        return nlibc_fail(_EFAULT);

    off_t want = *len;
    *len = 0;
    // 0 means "to the end of the file" on Darwin. The guest has no such
    // spelling, so it becomes a large count and the short answer below
    // reports what actually moved.
    size_t count = want > 0 ? (size_t) want : (size_t) SSIZE_MAX;

    sqword_t guest_off = offset;
    guest_addr_t off_ptr = native_scratch_put(&guest_off, sizeof(guest_off));
    if (off_ptr == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_sendfile64, out_fd, in_fd, off_ptr,
            (dword_t) count);
    if (res < 0)
        return nlibc_fail((int) res);
    *len = (off_t) res;
    // Darwin reports a short send as EAGAIN with *len set, not as success.
    if (want > 0 && res < want) {
        errno = EAGAIN;
        return -1;
    }
    return 0;
}

// SO_NOSIGPIPE is Darwin's per-socket "return EPIPE instead of raising
// SIGPIPE", and Linux has no counterpart -- it spells the same wish
// MSG_NOSIGNAL, per send, which write(2) on a socket cannot carry. So there is
// nothing to translate this into.
//
// Accepted rather than refused, because refusing it stops the caller dead:
// mio sets it on every socket it opens on an Apple target, so ENOPROTOOPT here
// meant no async Rust program could open a socket at all.
//
// What is NOT true afterwards: the socket does not actually suppress SIGPIPE.
// A write to a peer that has gone away raises it, and a task that has not
// handled or ignored SIGPIPE dies. That is how every native program already
// behaves, so this is a gap being named rather than one being opened --
// docs/TODO.md carries it.
static bool nlibc_sockopt_is_nosigpipe(int level, int option) {
#ifdef SO_NOSIGPIPE
    return level == SOL_SOCKET && option == SO_NOSIGPIPE;
#else
    (void) level; (void) option;
    return false;
#endif
}

int nlibc_setsockopt(int fd_no, int level, int option, const void *value, socklen_t len) {
    NATIVE_FRAME;
    if (nlibc_sockopt_is_nosigpipe(level, option))
        return 0;
    int guest_level;
    int guest_option = nlibc_sockopt_to_guest(level, option, &guest_level);
    if (guest_option < 0)
        return nlibc_fail(_ENOPROTOOPT);
    guest_addr_t guest_value = native_scratch_put(value, len);
    if (guest_value == 0 && len > 0)
        return nlibc_fail(_ENOMEM);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setsockopt, fd_no, guest_level,
            guest_option, guest_value, len));
}

int nlibc_getsockopt(int fd_no, int level, int option, void *value, socklen_t *len) {
    NATIVE_FRAME;
    if (len == NULL)
        return nlibc_fail(_EFAULT);
    // Answers what setsockopt above accepted, so a caller that sets and reads
    // back does not conclude the socket is in a state it never asked for.
    if (nlibc_sockopt_is_nosigpipe(level, option)) {
        if (value != NULL && *len >= sizeof(int)) {
            *(int *) value = 1;
            *len = sizeof(int);
            return 0;
        }
        return nlibc_fail(_EINVAL);
    }
    int guest_level;
    int guest_option = nlibc_sockopt_to_guest(level, option, &guest_level);
    if (guest_option < 0)
        return nlibc_fail(_ENOPROTOOPT);
    guest_addr_t guest_value = native_scratch_alloc(*len);
    dword_t size = *len;
    guest_addr_t guest_size = native_scratch_put(&size, sizeof(size));
    if ((guest_value == 0 && *len > 0) || guest_size == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_getsockopt, fd_no, guest_level,
            guest_option, guest_value, guest_size);
    if (res < 0)
        return nlibc_fail((int) res);
    if (native_scratch_get(&size, guest_size, sizeof(size)) < 0 ||
            (size > 0 && native_scratch_get(value, guest_value, size) < 0))
        return nlibc_fail(_EFAULT);
    *len = size;
    // SO_ERROR's value is an errno, and the guest's is a Linux number. Passed
    // through, a refused connection reached ssh as 111 -- Linux ECONNREFUSED,
    // and a number Darwin's strerror has no text for, so it printed
    // "Unknown error: 111". ETIMEDOUT (110) and EHOSTUNREACH (113) were the
    // same. A non-blocking connect reports how it ended only here, so every
    // failed connect was affected.
    if (level == SOL_SOCKET && option == SO_ERROR && value != NULL &&
            size >= sizeof(int) && *(int *) value != 0)
        *(int *) value = nlibc_host_errno(*(int *) value);
    return 0;
}

// The peer's credentials on a unix socket. Not routed through nlibc_getsockopt
// because Darwin has no SO_PEERCRED to translate FROM -- it spells this
// LOCAL_PEERCRED at a different level with a different struct -- so the option
// is named in the guest's numbering directly, which is what the table above
// does for every other constant that has no host equivalent.
//
// This is the most immediately provable of the whole set, because no fork
// stands in the way: channels.c's channel_post_mux_listener() accepts a
// ControlMaster connection on a guest AF_UNIX socket and then asks who is on
// the other end. The host's getpeereid either fails with ENOTSOCK on a
// descriptor number that means something else, or succeeds and reports the iOS
// account's uid 501 -- which channels.c compares against the routed getuid()'s
// 0 and refuses the client with "multiplex uid mismatch".
#define NLIBC_SO_PEERCRED_ 17

int nlibc_getpeereid(int fd_no, uid_t *euid, gid_t *egid) {
    NATIVE_FRAME;
    // The guest's struct ucred: pid, uid, gid, three 32-bit fields (fs/sock.h).
    struct { dword_t pid, uid, gid; } cred = { 0, 0, 0 };
    guest_addr_t guest_cred = native_scratch_alloc(sizeof(cred));
    dword_t size = sizeof(cred);
    guest_addr_t guest_size = native_scratch_put(&size, sizeof(size));
    if (guest_cred == 0 || guest_size == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_getsockopt, fd_no, NLIBC_SOL_SOCKET_,
            NLIBC_SO_PEERCRED_, guest_cred, guest_size);
    if (res < 0)
        return nlibc_fail((int) res);
    if (native_scratch_get(&cred, guest_cred, sizeof(cred)) < 0)
        return nlibc_fail(_EFAULT);
    // fs/sock/sockopt.c answers uid = gid = -1 for a socket with no peer to report --
    // an unconnected socket, or one that is not AF_UNIX at all. getpeereid's
    // contract is to fail there rather than hand back that sentinel.
    if (cred.uid == (dword_t) -1 && cred.gid == (dword_t) -1)
        return nlibc_fail(_ENOTCONN);
    if (euid != NULL)
        *euid = (uid_t) cred.uid;
    if (egid != NULL)
        *egid = (gid_t) cred.gid;
    return 0;
}

// ---------------------------------------------------------------- resolution
//
// getaddrinfo on the host reads the MAC's /etc/resolv.conf and /etc/hosts and
// answers from the Mac's resolver. What a guest asks for has to be answered
// from the guest -- not because the Mac's answer would be slower or scruffier
// but because it would be a different answer: the guest may run its own
// nameservers, its own /etc/hosts, a VPN, or a Tailscale name that the Mac
// cannot see, and the Mac may hold names the guest is not entitled to.
//
// So all three sources here are the guest's. A numeric address is parsed on
// the spot; then the guest's /etc/hosts; and then, for anything left, a stub
// resolver that reads the guest's /etc/resolv.conf and queries the nameservers
// it names -- over the sockets above, which are GUEST sockets, so a query
// leaves through the guest's network stack exactly like every other packet the
// guest sends.
//
// The DNS wire format below is written out again rather than called into.
// SmallCLUE's deps/smallclue/src/core.c already has a complete implementation
// (smallclueDnsEncodeName, smallclueDnsDecodeName, smallclueDnsQueryServer and
// a resolv.conf reader), but that lives ABOVE this file -- it is one of the
// programs the shim serves -- and calling up into it would invert the layering
// and make the shim depend on the applet set. The duplication is deliberate,
// and this copy is deliberately the smaller one: A and AAAA only, UDP only, no
// EDNS0, no TCP fallback on a truncated reply, since an address RRset that
// overflows 512 bytes is not a case a connecting program hits.

#define NLIBC_EAI_NONAME -2
#define NLIBC_EAI_AGAIN  -3
#define NLIBC_EAI_FAIL   -4
#define NLIBC_EAI_MEMORY -10

static int nlibc_parse_numeric(const char *node, int family, void *out, int *out_family) {
    struct in_addr v4;
    if ((family == AF_UNSPEC || family == AF_INET) && inet_pton(AF_INET, node, &v4) == 1) {
        memcpy(out, &v4, sizeof(v4));
        *out_family = AF_INET;
        return 0;
    }
    struct in6_addr v6;
    if ((family == AF_UNSPEC || family == AF_INET6) && inet_pton(AF_INET6, node, &v6) == 1) {
        memcpy(out, &v6, sizeof(v6));
        *out_family = AF_INET6;
        return 0;
    }
    return -1;
}

// The GUEST's /etc/hosts, read through the shim's own open/read.
static int nlibc_hosts_lookup(const char *node, int family, void *out, int *out_family) {
    FILE *f = nlibc_fopen("/etc/hosts", "r");
    if (f == NULL)
        return -1;
    char line[512];
    int found = -1;
    while (found < 0 && fgets(line, sizeof(line), f) != NULL) {
        char *hash = strchr(line, '#');
        if (hash != NULL)
            *hash = '\0';
        char *save = NULL;
        char *addr = strtok_r(line, " \t\r\n", &save);
        if (addr == NULL)
            continue;
        for (char *name = strtok_r(NULL, " \t\r\n", &save); name != NULL;
                name = strtok_r(NULL, " \t\r\n", &save)) {
            if (strcasecmp(name, node) == 0) {
                found = nlibc_parse_numeric(addr, family, out, out_family);
                break;
            }
        }
    }
    fclose(f);
    return found;
}

// ------------------------------------------------------------ the stub resolver

#define NLIBC_DNS_MAX_SERVERS 3
#define NLIBC_DNS_MAX_SEARCH  4
#define NLIBC_DNS_MAX_ADDRS   8
#define NLIBC_DNS_PORT        53
#define NLIBC_DNS_TYPE_A      1
#define NLIBC_DNS_TYPE_CNAME  5
#define NLIBC_DNS_TYPE_AAAA   28
#define NLIBC_DNS_CLASS_IN    1

// One address, family-tagged, in network order -- what a query yields and what
// the addrinfo builder below turns into a sockaddr.
struct nlibc_addr { int family; uint8_t raw[16]; };

struct nlibc_resolv {
    struct nlibc_addr servers[NLIBC_DNS_MAX_SERVERS];
    int server_count;
    char search[NLIBC_DNS_MAX_SEARCH][256];
    int search_count;
    int timeout_ms;
    int attempts;
    int ndots;
};

// The GUEST's /etc/resolv.conf, read the same way /etc/hosts is: through the
// shim's own fopen, so it is the guest's file and not the Mac's.
static void nlibc_read_resolv_conf(struct nlibc_resolv *rc) {
    memset(rc, 0, sizeof(*rc));
    rc->timeout_ms = 2000;   // per server per attempt
    rc->attempts = 2;
    rc->ndots = 1;

    FILE *f = nlibc_fopen("/etc/resolv.conf", "r");
    if (f == NULL)
        return;
    char line[512];
    while (fgets(line, sizeof(line), f) != NULL) {
        char *comment = strpbrk(line, "#;");
        if (comment != NULL)
            *comment = '\0';
        char *save = NULL;
        char *key = strtok_r(line, " \t\r\n", &save);
        if (key == NULL)
            continue;
        if (strcmp(key, "nameserver") == 0) {
            char *value = strtok_r(NULL, " \t\r\n", &save);
            struct nlibc_addr server;
            memset(&server, 0, sizeof(server));
            if (value != NULL && rc->server_count < NLIBC_DNS_MAX_SERVERS &&
                    nlibc_parse_numeric(value, AF_UNSPEC, server.raw, &server.family) == 0)
                rc->servers[rc->server_count++] = server;
        } else if (strcmp(key, "search") == 0 || strcmp(key, "domain") == 0) {
            rc->search_count = 0;   // a later line replaces an earlier one
            for (char *value = strtok_r(NULL, " \t\r\n", &save);
                    value != NULL && rc->search_count < NLIBC_DNS_MAX_SEARCH;
                    value = strtok_r(NULL, " \t\r\n", &save))
                snprintf(rc->search[rc->search_count++], sizeof(rc->search[0]), "%s", value);
        } else if (strcmp(key, "options") == 0) {
            for (char *value = strtok_r(NULL, " \t\r\n", &save); value != NULL;
                    value = strtok_r(NULL, " \t\r\n", &save)) {
                int n;
                if (strncmp(value, "timeout:", 8) == 0 && (n = atoi(value + 8)) > 0)
                    rc->timeout_ms = (n > 30 ? 30 : n) * 1000;
                else if (strncmp(value, "attempts:", 9) == 0 && (n = atoi(value + 9)) > 0)
                    rc->attempts = n > 5 ? 5 : n;
                else if (strncmp(value, "ndots:", 6) == 0 && (n = atoi(value + 6)) >= 0)
                    rc->ndots = n > 15 ? 15 : n;
            }
        }
    }
    fclose(f);
}

// "www.example.com" -> 3www7example3com0. Returns the encoded length, or 0 if
// the name will not fit or is not a legal name.
static size_t nlibc_dns_encode_name(const char *name, uint8_t *buf, size_t size) {
    size_t pos = 0;
    for (const char *p = name; *p != '\0'; ) {
        const char *dot = strchr(p, '.');
        size_t label = dot != NULL ? (size_t) (dot - p) : strlen(p);
        if (label == 0) {
            // A single trailing dot is the root and ends the name; an empty
            // label anywhere else is malformed.
            if (dot != NULL && dot[1] == '\0')
                break;
            return 0;
        }
        if (label > 63 || pos + label + 2 > size)
            return 0;
        buf[pos++] = (uint8_t) label;
        memcpy(buf + pos, p, label);
        pos += label;
        p += label;
        if (*p == '.')
            p++;
    }
    if (pos + 1 > size)
        return 0;
    buf[pos++] = 0;
    return pos;
}

// Reads the name at `pos` into `out` and sets `*after` past the name AS IT
// APPEARS AT `pos` -- past the compression pointer itself, not into what it
// points at, which is what walking a record needs. A pointer may only go
// BACKWARDS, which is both the rule and what makes a crafted reply unable to
// spin this forever.
static bool nlibc_dns_decode_name(const uint8_t *msg, size_t len, size_t pos,
        char *out, size_t out_size, size_t *after) {
    size_t out_len = 0;
    bool jumped = false;
    unsigned guard = 0;
    if (out != NULL && out_size > 0)
        out[0] = '\0';
    for (;;) {
        if (guard++ > 128 || pos >= len)
            return false;
        uint8_t n = msg[pos];
        if ((n & 0xc0) == 0xc0) {
            if (pos + 1 >= len)
                return false;
            size_t target = ((size_t) (n & 0x3f) << 8) | msg[pos + 1];
            if (!jumped && after != NULL)
                *after = pos + 2;
            jumped = true;
            if (target >= pos)
                return false;
            pos = target;
            continue;
        }
        if (n > 63)
            return false;
        if (n == 0) {
            if (!jumped && after != NULL)
                *after = pos + 1;
            return true;
        }
        if (pos + 1 + n > len)
            return false;
        if (out != NULL) {
            if (out_len + n + 2 > out_size)
                return false;
            if (out_len > 0)
                out[out_len++] = '.';
            memcpy(out + out_len, msg + pos + 1, n);
            out_len += n;
            out[out_len] = '\0';
        }
        pos += 1 + n;
    }
}

// One question out, one reply in, over a GUEST socket -- so the packet leaves
// through the guest's stack and reaches whatever the guest's routing says,
// which is the whole point of not calling the Mac's resolver. Returns the
// reply length or -1.
static ssize_t nlibc_dns_exchange(const struct nlibc_addr *server,
        const uint8_t *query, size_t qlen, int timeout_ms,
        uint8_t *reply, size_t reply_size) {
    union { struct sockaddr_in v4; struct sockaddr_in6 v6; } sa;
    socklen_t salen;
    memset(&sa, 0, sizeof(sa));
    if (server->family == AF_INET) {
#if !defined(__linux__)   // BSD-only sockaddr length field
        sa.v4.sin_len = sizeof(sa.v4);
#endif
        sa.v4.sin_family = AF_INET;
        sa.v4.sin_port = htons(NLIBC_DNS_PORT);
        memcpy(&sa.v4.sin_addr, server->raw, 4);
        salen = sizeof(sa.v4);
    } else {
#if !defined(__linux__)   // BSD-only sockaddr length field
        sa.v6.sin6_len = sizeof(sa.v6);
#endif
        sa.v6.sin6_family = AF_INET6;
        sa.v6.sin6_port = htons(NLIBC_DNS_PORT);
        memcpy(&sa.v6.sin6_addr, server->raw, 16);
        salen = sizeof(sa.v6);
    }

    int fd = nlibc_socket(server->family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    ssize_t got = -1;
    // connect() rather than sendto(): it filters the reply to the server that
    // was asked, and it turns an ICMP port-unreachable into an error on the
    // next call instead of a wait for the full timeout.
    if (nlibc_connect(fd, &sa, salen) == 0 &&
            nlibc_send(fd, query, qlen, 0) == (ssize_t) qlen) {
        // The timeout is the whole reason this cannot hang: a nameserver that
        // is listed and does not answer costs timeout_ms and no more.
        struct pollfd pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (nlibc_poll(&pfd, 1, timeout_ms) == 1 && (pfd.revents & POLLIN))
            got = nlibc_recv(fd, reply, reply_size, 0);
    }
    nlibc_close(fd);
    return got;
}

// Walks the answer section, following CNAMEs. A recursive resolver returns the
// chain and the addresses it ends at in the same message, so a hop is a
// re-walk of the section with the new owner name rather than another query.
// Returns how many addresses were written.
static int nlibc_dns_answers(const uint8_t *msg, size_t len, const char *qname,
        int qtype, struct nlibc_addr *out, int max) {
    if (len < 12)
        return 0;
    unsigned qdcount = ((unsigned) msg[4] << 8) | msg[5];
    unsigned ancount = ((unsigned) msg[6] << 8) | msg[7];
    size_t answers = 12;
    for (unsigned i = 0; i < qdcount; i++) {
        if (!nlibc_dns_decode_name(msg, len, answers, NULL, 0, &answers))
            return 0;
        answers += 4;   // QTYPE + QCLASS
        if (answers > len)
            return 0;
    }

    char target[256];
    snprintf(target, sizeof(target), "%s", qname);
    size_t tlen = strlen(target);
    if (tlen > 0 && target[tlen - 1] == '.')
        target[tlen - 1] = '\0';

    size_t need = qtype == NLIBC_DNS_TYPE_AAAA ? 16 : 4;
    int count = 0;
    for (int hop = 0; hop < 8; hop++) {
        char next[256];
        next[0] = '\0';
        size_t pos = answers;
        for (unsigned i = 0; i < ancount && pos < len; i++) {
            char owner[256];
            if (!nlibc_dns_decode_name(msg, len, pos, owner, sizeof(owner), &pos))
                return count;
            if (pos + 10 > len)
                return count;
            unsigned type = ((unsigned) msg[pos] << 8) | msg[pos + 1];
            unsigned class = ((unsigned) msg[pos + 2] << 8) | msg[pos + 3];
            unsigned rdlen = ((unsigned) msg[pos + 8] << 8) | msg[pos + 9];
            size_t rdata = pos + 10;
            pos = rdata + rdlen;
            if (pos > len)
                return count;
            if (class != NLIBC_DNS_CLASS_IN || strcasecmp(owner, target) != 0)
                continue;
            if (type == NLIBC_DNS_TYPE_CNAME) {
                if (next[0] == '\0') {
                    size_t ignored = 0;
                    if (!nlibc_dns_decode_name(msg, len, rdata, next, sizeof(next), &ignored))
                        next[0] = '\0';
                }
            } else if ((int) type == qtype && rdlen == need && count < max) {
                out[count].family = qtype == NLIBC_DNS_TYPE_AAAA ? AF_INET6 : AF_INET;
                memset(out[count].raw, 0, sizeof(out[count].raw));
                memcpy(out[count].raw, msg + rdata, need);
                count++;
            }
        }
        if (count > 0 || next[0] == '\0')
            break;
        snprintf(target, sizeof(target), "%s", next);
    }
    return count;
}

// Asks every configured server, `attempts` times round, until one answers.
// Returns the reply's length, NLIBC_EAI_NONAME for an authoritative NXDOMAIN,
// or NLIBC_EAI_AGAIN when nothing answered at all.
//
// Split out from nlibc_dns_query below because there are two shapes of answer
// to walk -- addresses for A and AAAA, a name for PTR -- and only the walking
// differs. Asking is identical, down to the per-exchange ID.
static ssize_t nlibc_dns_transact(const struct nlibc_resolv *rc, const char *name,
        int qtype, uint8_t *reply, size_t reply_size) {
    uint8_t query[512];
    memset(query, 0, sizeof(query));
    size_t name_len = nlibc_dns_encode_name(name, query + 12, sizeof(query) - 12 - 4);
    if (name_len == 0)
        return NLIBC_EAI_NONAME;
    size_t qlen = 12 + name_len;
    query[2] = 0x01;   // RD: ask the server to recurse
    query[5] = 0x01;   // QDCOUNT = 1
    query[qlen++] = (uint8_t) (qtype >> 8);
    query[qlen++] = (uint8_t) (qtype & 0xff);
    query[qlen++] = 0;
    query[qlen++] = NLIBC_DNS_CLASS_IN;

    for (int attempt = 0; attempt < rc->attempts; attempt++) {
        for (int s = 0; s < rc->server_count; s++) {
            // A fresh ID per exchange, so a late reply to the previous attempt
            // cannot be mistaken for this one's.
            uint16_t id = (uint16_t) arc4random();
            query[0] = (uint8_t) (id >> 8);
            query[1] = (uint8_t) (id & 0xff);

            ssize_t n = nlibc_dns_exchange(&rc->servers[s], query, qlen,
                    rc->timeout_ms, reply, reply_size);
            if (n < 12 || reply[0] != query[0] || reply[1] != query[1])
                continue;
            if ((reply[2] & 0x80) == 0)   // not a response
                continue;
            int rcode = reply[3] & 0x0f;
            if (rcode == 3)               // NXDOMAIN: an answer, and it is "no"
                return NLIBC_EAI_NONAME;
            if (rcode != 0)               // SERVFAIL and friends: try the next
                continue;
            return n;
        }
    }
    return NLIBC_EAI_AGAIN;
}

// The address form of that: how many addresses were written (0 means "the name
// is fine, it just has no record of this type"), or a negative NLIBC_EAI_*.
static int nlibc_dns_query(const struct nlibc_resolv *rc, const char *name, int qtype,
        struct nlibc_addr *out, int max) {
    uint8_t reply[2048];
    ssize_t n = nlibc_dns_transact(rc, name, qtype, reply, sizeof(reply));
    if (n < 0)
        return (int) n;
    return nlibc_dns_answers(reply, (size_t) n, name, qtype, out, max);
}

// The name -> addresses path: resolv.conf, the search list, then A and AAAA.
// Returns a count, or a negative NLIBC_EAI_*.
static int nlibc_dns_lookup(const char *node, int family, struct nlibc_addr *out, int max) {
    struct nlibc_resolv rc;
    nlibc_read_resolv_conf(&rc);
    if (rc.server_count == 0)
        return NLIBC_EAI_NONAME;   // nothing configured to ask

    size_t node_len = strlen(node);
    if (node_len == 0 || node_len > 255)
        return NLIBC_EAI_NONAME;
    bool absolute = node[node_len - 1] == '.';
    int dots = 0;
    for (const char *p = node; *p != '\0'; p++)
        if (*p == '.')
            dots++;

    // Candidate order, as a resolver does it: a name with at least `ndots`
    // dots (or a trailing one) is tried as written first, a shorter one goes
    // through the search list first.
    char candidates[NLIBC_DNS_MAX_SEARCH + 1][320];
    int n = 0;
    bool bare_first = absolute || dots >= rc.ndots;
    if (bare_first)
        snprintf(candidates[n++], sizeof(candidates[0]), "%s", node);
    if (!absolute)
        for (int i = 0; i < rc.search_count && n < NLIBC_DNS_MAX_SEARCH + 1; i++)
            snprintf(candidates[n++], sizeof(candidates[0]), "%s.%s", node, rc.search[i]);
    if (!bare_first && n < NLIBC_DNS_MAX_SEARCH + 1)
        snprintf(candidates[n++], sizeof(candidates[0]), "%s", node);

    int last = NLIBC_EAI_NONAME;
    for (int i = 0; i < n; i++) {
        int count = 0;
        bool nxdomain = false;
        // A before AAAA: the list is handed back in this order and a caller
        // walks it in order, so a guest without working IPv6 connects on the
        // first address rather than after a timeout.
        if (family == AF_UNSPEC || family == AF_INET) {
            int got = nlibc_dns_query(&rc, candidates[i], NLIBC_DNS_TYPE_A, out, max);
            // Two answers that make the rest of the work pointless: nothing
            // answered (the AAAA would wait out the same timeouts twice over),
            // and NXDOMAIN (the name does not exist for ANY type). Both are
            // the difference between a bounded failure and a long one.
            if (got == NLIBC_EAI_AGAIN)
                return got;
            if (got == NLIBC_EAI_NONAME)
                nxdomain = true;
            if (got < 0)
                last = got;
            else
                count += got;
        }
        if (!nxdomain && (family == AF_UNSPEC || family == AF_INET6) && count < max) {
            int got = nlibc_dns_query(&rc, candidates[i], NLIBC_DNS_TYPE_AAAA,
                    out + count, max - count);
            if (got == NLIBC_EAI_AGAIN && count == 0)
                return got;
            if (got < 0)
                last = got;
            else
                count += got;
        }
        if (count > 0)
            return count;
    }
    return last;
}

int nlibc_getaddrinfo(const char *node, const char *service,
        const struct addrinfo *hints, struct addrinfo **res) {
    if (res == NULL)
        return NLIBC_EAI_FAIL;
    *res = NULL;
    // One of the two may be missing. No name means this machine; see below.
    if (node == NULL && service == NULL)
        return NLIBC_EAI_NONAME;

    int family = hints != NULL ? hints->ai_family : AF_UNSPEC;
    int socktype = hints != NULL && hints->ai_socktype != 0 ? hints->ai_socktype : SOCK_STREAM;
    int protocol = hints != NULL ? hints->ai_protocol : 0;

    // The port first: a bad service is a cheaper "no" than a DNS round trip.
    // Numeric, or a name from the GUEST's /etc/services through the walker at
    // the end of this file -- the Mac's list would be a different answer for
    // the same reason its resolver would be.
    unsigned port = 0;
    if (service != NULL && service[0] != '\0') {
        char *end = NULL;
        unsigned long parsed = strtoul(service, &end, 10);
        if (end != NULL && *end == '\0' && parsed <= 65535) {
            port = (unsigned) parsed;
        } else {
            const char *want_proto = socktype == SOCK_DGRAM ? "udp" : "tcp";
            int resolved = -1;
            nlibc_setservent(1);
            for (struct servent *se = nlibc_getservent(); se != NULL;
                    se = nlibc_getservent()) {
                if (se->s_name != NULL && strcmp(se->s_name, service) == 0 &&
                        (se->s_proto == NULL || strcmp(se->s_proto, want_proto) == 0)) {
                    resolved = ntohs((uint16_t) se->s_port);
                    break;
                }
            }
            nlibc_endservent();
            if (resolved < 0)
                return NLIBC_EAI_NONAME;
            port = (unsigned) resolved;
        }
    }

    // Then the address. Three sources, in the order they take precedence: a
    // numeric address, then the guest's /etc/hosts, then the guest's
    // nameservers. /etc/hosts winning over DNS is the same rule every other
    // resolver follows, and the reason an entry there is how a guest overrides
    // a name.
    struct nlibc_addr addrs[NLIBC_DNS_MAX_ADDRS];
    memset(addrs, 0, sizeof(addrs));
    int count;
    if (node == NULL) {
        // To listen on (AI_PASSIVE), every address; to connect to, or to listen on for
        // this machine alone, loopback. In glibc's order. This is how ssh finds where
        // to listen for -L and -D, which failed here until 2026-12-31.
        bool passive = hints != NULL && (hints->ai_flags & AI_PASSIVE);
        struct nlibc_addr v4 = { .family = AF_INET }, v6 = { .family = AF_INET6 };
        if (!passive) {
            v4.raw[0] = 127, v4.raw[3] = 1;
            v6.raw[15] = 1;
        }
        count = 0;
        if (family == AF_UNSPEC || family == AF_INET6)
            addrs[count++] = v6;
        if (family == AF_UNSPEC || family == AF_INET)
            addrs[count++] = v4;
        if (passive && count == 2)
            addrs[0] = v4, addrs[1] = v6;
        if (count == 0)
            return NLIBC_EAI_FAIL;
    } else if (nlibc_parse_numeric(node, family, addrs[0].raw, &addrs[0].family) == 0) {
        count = 1;
    } else if (hints != NULL && (hints->ai_flags & AI_NUMERICHOST)) {
        return NLIBC_EAI_NONAME;
    } else if (nlibc_hosts_lookup(node, family, addrs[0].raw, &addrs[0].family) == 0) {
        count = 1;
    } else {
        count = nlibc_dns_lookup(node, family, addrs, NLIBC_DNS_MAX_ADDRS);
        if (count < 0)
            return count;
        if (count == 0)
            return NLIBC_EAI_NONAME;
    }

    // One addrinfo per address, chained -- the same shape the numeric case
    // always produced, so nlibc_freeaddrinfo is unchanged and a caller that
    // walks ai_next now has more than one thing to walk.
    struct addrinfo *head = NULL, **tail = &head;
    for (int i = 0; i < count; i++) {
        struct addrinfo *ai = calloc(1, sizeof(*ai));
        if (ai == NULL) {
            nlibc_freeaddrinfo(head);
            return NLIBC_EAI_MEMORY;
        }
        if (addrs[i].family == AF_INET) {
            struct sockaddr_in *sa = calloc(1, sizeof(*sa));
            if (sa == NULL) { free(ai); nlibc_freeaddrinfo(head); return NLIBC_EAI_MEMORY; }
#if !defined(__linux__)   // BSD-only sockaddr length field
            sa->sin_len = sizeof(*sa);
#endif
            sa->sin_family = AF_INET;
            sa->sin_port = htons((uint16_t) port);
            memcpy(&sa->sin_addr, addrs[i].raw, sizeof(sa->sin_addr));
            ai->ai_addr = (struct sockaddr *) sa;
            ai->ai_addrlen = sizeof(*sa);
        } else {
            struct sockaddr_in6 *sa = calloc(1, sizeof(*sa));
            if (sa == NULL) { free(ai); nlibc_freeaddrinfo(head); return NLIBC_EAI_MEMORY; }
#if !defined(__linux__)   // BSD-only sockaddr length field
            sa->sin6_len = sizeof(*sa);
#endif
            sa->sin6_family = AF_INET6;
            sa->sin6_port = htons((uint16_t) port);
            memcpy(&sa->sin6_addr, addrs[i].raw, sizeof(sa->sin6_addr));
            ai->ai_addr = (struct sockaddr *) sa;
            ai->ai_addrlen = sizeof(*sa);
        }
        ai->ai_family = addrs[i].family;
        ai->ai_socktype = socktype;
        ai->ai_protocol = protocol;
        *tail = ai;
        tail = &ai->ai_next;
    }
    *res = head;
    return head != NULL ? 0 : NLIBC_EAI_NONAME;
}

void nlibc_freeaddrinfo(struct addrinfo *res) {
    while (res != NULL) {
        struct addrinfo *next = res->ai_next;
        free(res->ai_addr);
        free(res->ai_canonname);
        free(res);
        res = next;
    }
}

const char *nlibc_gai_strerror(int code) {
    switch (code) {
        case 0:                return "no error";
        case NLIBC_EAI_NONAME: return "name or service not known";
        case NLIBC_EAI_AGAIN:  return "temporary failure in name resolution";
        case NLIBC_EAI_MEMORY: return "memory allocation failure";
        default:               return "non-recoverable failure in name resolution";
    }
}

// The reverse direction is a PTR query, which the resolver above could serve
// -- but nothing native asks for a name back: ssh prints and compares the
// numeric form, and a wrong reverse name is worse than none. So this stays
// numeric-only. NI_NAMEREQD asks for a name or nothing, which is exactly what
// has to fail here.
//
// Either half may be asked for alone. ssh's get_sock_port() wants only the
// port (host NULL, NI_NUMERICSERV) and treats a failure as fatal, so refusing
// a NULL host -- which this did -- killed a connection that had already been
// made.
int nlibc_getnameinfo(const void *addr, socklen_t addrlen, char *host, socklen_t hostlen,
        char *serv, socklen_t servlen, int flags) {
    const struct sockaddr *sa = addr;
    bool want_host = host != NULL && hostlen > 0;
    bool want_serv = serv != NULL && servlen > 0;
    if (sa == NULL || (!want_host && !want_serv))
        return NLIBC_EAI_FAIL;
    if (want_host && (flags & NI_NAMEREQD))
        return NLIBC_EAI_NONAME;
    const void *raw;
    unsigned port;
    if (sa->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        raw = &((const struct sockaddr_in *) addr)->sin_addr;
        port = ntohs(((const struct sockaddr_in *) addr)->sin_port);
    } else if (sa->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        raw = &((const struct sockaddr_in6 *) addr)->sin6_addr;
        port = ntohs(((const struct sockaddr_in6 *) addr)->sin6_port);
    } else {
        return NLIBC_EAI_FAIL;
    }
    if (want_host && inet_ntop(sa->sa_family, raw, host, hostlen) == NULL)
        return NLIBC_EAI_FAIL;
    // The service name would come from the guest's /etc/services; numeric is
    // what every caller here asks for (NI_NUMERICSERV) and what a port with no
    // entry gets anyway.
    if (want_serv)
        snprintf(serv, servlen, "%u", port);
    return 0;
}

// getifaddrs enumerates the HOST's interfaces -- en0, the Mac's addresses --
// and that is the RIGHT answer here, which is not obvious and was got wrong
// once: this used to refuse with ENOSYS to keep the Mac's interfaces from
// being reported as the guest's.
//
// But AOK has no interfaces of its own. It has no network stack: a guest
// socket is a host socket (fs/sock/), so the addresses a guest program can
// bind to and the routes its packets take are the host's. The kernel already
// says so out loud -- fs/proc/net.c builds /proc/net/dev, /proc/net/if_inet6
// and /proc/net/route by calling this very function -- so `cat /proc/net/dev`
// in the guest already lists en0 and awdl0. Refusing here did not hide the
// host's interfaces; it only made the native `ipaddr` disagree with /proc.
//
// A straight passthrough is therefore the same data /proc/net/dev is built
// from, reached the same way, and struct ifaddrs is the host's own layout on
// both sides of the call since native code is compiled against these headers.
int nlibc_getifaddrs(struct ifaddrs **ifap) {
    if (ifap == NULL) {
        errno = EINVAL;
        return -1;
    }
    *ifap = NULL;
    // A program in a private network namespace has that namespace's
    // interfaces, which is "lo" (kernel/net_ns.h) and its veth and dummy
    // links (fs/net_vif.h), and not the host's. One block, as the host's own
    // list is, so that freeifaddrs frees it. In the initial namespace the links
    // are beside the host's, which are copied into the block before them.
    struct net_namespace *net_ns = current_net_ns();
    struct ifaddrs *host = NULL;
    int n_host = 0;
    if (net_ns != NULL || net_vif_any()) {
        if (net_ns == NULL && host_ifaddrs_get(&host) != 0)
            return -1;
        for (const struct ifaddrs *at = host; at != NULL; at = at->ifa_next)
            n_host++;
        struct nlibc_ifaddr_entry {
            struct ifaddrs ifa;
            struct sockaddr_storage addr, mask, broadcast;
#ifdef __APPLE__
            struct sockaddr_dl dl;
            struct if_data data;
#endif
            char name[NET_VIF_NAME_MAX];
        };
        struct net_vif_info vifs[64];
        int n_vifs = net_vif_list(net_ns, vifs, 64);
        if (n_vifs > 64)
            n_vifs = 64;
        // A link entry an interface, and one an address.
        int total = net_ns == NULL ? n_host :
            1 + (atomic_load(&net_ns->lo_addr4) ? 1 : 0) + (atomic_load(&net_ns->lo_addr6) ? 1 : 0);
        for (int i = 0; i < n_vifs; i++)
            total += 1 + vifs[i].n_addrs;
        struct nlibc_ifaddr_entry *entries = calloc((size_t) total, sizeof(*entries));
        if (entries == NULL) {
            if (host != NULL)
                freeifaddrs(host);
            errno = ENOMEM;
            return -1;
        }
        int used = 0;
        for (const struct ifaddrs *at = host; at != NULL; at = at->ifa_next) {
            struct nlibc_ifaddr_entry *e = &entries[used++];
            snprintf(e->name, sizeof(e->name), "%s", at->ifa_name != NULL ? at->ifa_name : "");
            e->ifa.ifa_name = e->name;
            e->ifa.ifa_flags = at->ifa_flags;
            const struct sockaddr *from[3] = {at->ifa_addr, at->ifa_netmask, at->ifa_dstaddr};
            struct sockaddr_storage *to[3] = {&e->addr, &e->mask, &e->broadcast};
            struct sockaddr **said[3] = {&e->ifa.ifa_addr, &e->ifa.ifa_netmask, &e->ifa.ifa_dstaddr};
            for (int k = 0; k < 3; k++) {
                if (from[k] == NULL)
                    continue;
#ifdef __APPLE__
                size_t size = from[k]->sa_len < sizeof(*to[k]) ? from[k]->sa_len : sizeof(*to[k]);
#else
                size_t size = from[k]->sa_family == AF_INET ? sizeof(struct sockaddr_in) :
                    from[k]->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6) : 20;     // sockaddr_ll
#endif
                memcpy(to[k], from[k], size);
                *said[k] = (struct sockaddr *) to[k];
            }
#ifdef __APPLE__
            if (at->ifa_data != NULL && at->ifa_addr != NULL && at->ifa_addr->sa_family == AF_LINK) {
                memcpy(&e->data, at->ifa_data, sizeof(e->data));
                e->ifa.ifa_data = &e->data;
            }
#endif
        }
        if (host != NULL)
            freeifaddrs(host);
        for (int i = net_ns != NULL ? -1 : 0; i < n_vifs; i++) {
            const char *name = i < 0 ? "lo" : vifs[i].name;
            unsigned flags = i < 0
                ? IFF_LOOPBACK | (atomic_load(&net_ns->lo_up) ? IFF_UP | IFF_RUNNING : 0)
                : (vifs[i].broadcast ? IFF_BROADCAST : IFF_POINTOPOINT) |
                  (vifs[i].multicast ? IFF_MULTICAST : 0) | (vifs[i].noarp ? IFF_NOARP : 0) |
                  (vifs[i].up ? IFF_UP : 0) | (vifs[i].lower_up ? IFF_RUNNING : 0);
            struct nlibc_ifaddr_entry *link = &entries[used++];
            snprintf(link->name, sizeof(link->name), "%s", name);
            link->ifa.ifa_name = link->name;
            link->ifa.ifa_flags = flags;
#ifdef __APPLE__
            // The link-level entry every interface has on this host: callers
            // written against it read ifa_addr without asking whether it is there.
            size_t nlen = strlen(name);
            link->dl.sdl_len = sizeof(link->dl);
            link->dl.sdl_family = AF_LINK;
            link->dl.sdl_index = (u_short) (i < 0 ? 1 : vifs[i].index);
            link->dl.sdl_type = i < 0 ? 24 /* IFT_LOOP */ : 6 /* IFT_ETHER */;
            link->dl.sdl_nlen = (u_char) nlen;
            memcpy(link->dl.sdl_data, name, nlen);
            if (i >= 0 && nlen + 6 <= sizeof(link->dl.sdl_data)) {
                link->dl.sdl_alen = 6;
                memcpy(link->dl.sdl_data + nlen, vifs[i].mac, 6);
            }
            link->ifa.ifa_addr = (struct sockaddr *) &link->dl;
#endif
            int n_addrs = i < 0 ? 2 : vifs[i].n_addrs;
            for (int j = 0; j < n_addrs; j++) {
                bool v6;
                uint8_t prefix, bytes[16] = {0};
                if (i < 0) {
                    v6 = j == 1;
                    if (!(v6 ? atomic_load(&net_ns->lo_addr6) : atomic_load(&net_ns->lo_addr4)))
                        continue;
                    prefix = v6 ? 128 : 8;
                    if (v6)
                        bytes[15] = 1;
                    else
                        bytes[0] = 127, bytes[3] = 1;
                } else {
                    v6 = vifs[i].addrs[j].v6;
                    prefix = vifs[i].addrs[j].prefix;
                    memcpy(bytes, vifs[i].addrs[j].addr, 16);
                }
                struct nlibc_ifaddr_entry *e = &entries[used++];
                snprintf(e->name, sizeof(e->name), "%s", name);
                e->ifa.ifa_name = e->name;
                e->ifa.ifa_flags = flags;
                uint8_t mask[16] = {0};
                for (int k = 0; k < 16; k++) {
                    int bits = (int) prefix - k * 8;
                    mask[k] = bits >= 8 ? 0xff : bits <= 0 ? 0 : (uint8_t) (0xff << (8 - bits));
                }
                if (v6) {
                    struct sockaddr_in6 *addr = (struct sockaddr_in6 *) &e->addr, *m = (struct sockaddr_in6 *) &e->mask;
                    addr->sin6_family = m->sin6_family = AF_INET6;
#ifdef __APPLE__
                    addr->sin6_len = m->sin6_len = sizeof(struct sockaddr_in6);
#endif
                    memcpy(&addr->sin6_addr, bytes, 16);
                    memcpy(&m->sin6_addr, mask, 16);
                } else {
                    struct sockaddr_in *addr = (struct sockaddr_in *) &e->addr, *m = (struct sockaddr_in *) &e->mask;
                    addr->sin_family = m->sin_family = AF_INET;
#ifdef __APPLE__
                    addr->sin_len = m->sin_len = sizeof(struct sockaddr_in);
#endif
                    memcpy(&addr->sin_addr, bytes, 4);
                    memcpy(&m->sin_addr, mask, 4);
                    // The broadcast address, or the far end: one field for both.
                    static const uint8_t none[4];
                    const uint8_t *other = i < 0 ? none :
                        memcmp(vifs[i].addrs[j].broadcast, none, 4) != 0 ? vifs[i].addrs[j].broadcast :
                        !vifs[i].broadcast ? vifs[i].addrs[j].dst : none;
                    if (memcmp(other, none, 4) != 0) {
                        struct sockaddr_in *b = (struct sockaddr_in *) &e->broadcast;
                        *b = *addr;
                        memcpy(&b->sin_addr, other, 4);
                        e->ifa.ifa_broadaddr = (struct sockaddr *) b;
                    }
                }
                e->ifa.ifa_addr = (struct sockaddr *) &e->addr;
                e->ifa.ifa_netmask = (struct sockaddr *) &e->mask;
            }
        }
        for (int i = 0; i + 1 < used; i++)
            entries[i].ifa.ifa_next = &entries[i + 1].ifa;
        *ifap = &entries[0].ifa;
        return 0;
    }
    // The host's own list, with the loopback called "lo" (fs/net_route.h).
    return host_ifaddrs_get(ifap);
}
unsigned int nlibc_if_nametoindex(const char *name) {
    if (name == NULL) {
        errno = ENXIO;
        return 0;
    }
    // The same split as nlibc_getifaddrs: a private namespace has its own
    // interfaces and its own numbers for them.
    struct net_namespace *net_ns = current_net_ns();
    if (net_ns != NULL) {
        if (strcmp(name, "lo") == 0)
            return 1;
        struct net_vif_info vif;
        if (net_vif_get(net_ns, 0, name, &vif) == 0 && vif.index > 0)
            return (unsigned int) vif.index;
        errno = ENXIO;
        return 0;
    }
    return net_vif_main_index(name);
}
void nlibc_freeifaddrs(struct ifaddrs *ifa) {
    if (ifa != NULL)
        freeifaddrs(ifa);
}

// ------------------------------------------------------- the hostent family
//
// The OLDER resolver interface, and it was reaching the HOST's while
// getaddrinfo directly above already asked the guest's -- one binary, two
// resolvers, free to disagree. zsh's zsh/net/tcp and zsh/zftp are the callers:
// `ztcp host port` resolves through getipnodebyname, because config.h defines
// HAVE_GETIPNODEBYNAME and that makes zsh_getipnodebyname a plain #define onto
// the host's (Src/Modules/tcp.c compiles its own portable version out), and the
// bare `ztcp` session listing reverse-resolves each end with gethostbyaddr.
// zftp adds getprotobyname, which is at the end of this file with the other
// /etc database readers.
//
// Everything here is built ON the machinery above rather than beside it, so
// there is one resolver in this file and one precedence rule: a numeric
// address as itself, then the guest's /etc/hosts, then the guest's
// /etc/resolv.conf nameservers over guest sockets.
//
// getipnodebyname and freehostent had to move TOGETHER, and that is the
// load-bearing part of this block rather than an aside. getipnodebyname's
// contract is that the CALLER frees the result with freehostent; route one and
// not the other and the program hands a pointer from one allocator to the
// other's free path. That is heap corruption rather than a wrong answer -- the
// failure this file is least equipped to debug. gethostbyname and gethostbyaddr
// have the opposite contract (a buffer the caller must NOT free), so both
// shapes exist below and freehostent has to tell them apart, which is the only
// reason `heap` is a field rather than an assumption.

#define NLIBC_DNS_TYPE_PTR 12

// "1.2.0.192.in-addr.arpa", or the nibble-reversed ip6.arpa form -- the name a
// reverse lookup actually asks for.
static bool nlibc_reverse_name(const void *raw, int family, char *out, size_t out_size) {
    const uint8_t *b = raw;
    if (family == AF_INET)
        return (size_t) snprintf(out, out_size, "%u.%u.%u.%u.in-addr.arpa",
                b[3], b[2], b[1], b[0]) < out_size;
    if (family != AF_INET6 || out_size < 74)
        return false;
    static const char hex[] = "0123456789abcdef";
    size_t at = 0;
    for (int i = 15; i >= 0; i--) {
        out[at++] = hex[b[i] & 0x0f];
        out[at++] = '.';
        out[at++] = hex[(b[i] >> 4) & 0x0f];
        out[at++] = '.';
    }
    snprintf(out + at, out_size - at, "ip6.arpa");
    return true;
}

// The first PTR record in the answer section whose owner is the name asked.
// The same walk nlibc_dns_answers does, reading a NAME out of the rdata rather
// than an address -- and with the same protection, since every name goes
// through nlibc_dns_decode_name, whose backward-only pointer rule is what stops
// a crafted reply from spinning here.
static bool nlibc_dns_ptr_answer(const uint8_t *msg, size_t len, const char *qname,
        char *out, size_t out_size) {
    if (len < 12)
        return false;
    unsigned qdcount = ((unsigned) msg[4] << 8) | msg[5];
    unsigned ancount = ((unsigned) msg[6] << 8) | msg[7];
    size_t pos = 12;
    for (unsigned i = 0; i < qdcount; i++) {
        if (!nlibc_dns_decode_name(msg, len, pos, NULL, 0, &pos))
            return false;
        pos += 4;   // QTYPE + QCLASS
        if (pos > len)
            return false;
    }
    for (unsigned i = 0; i < ancount && pos < len; i++) {
        char owner[256];
        if (!nlibc_dns_decode_name(msg, len, pos, owner, sizeof(owner), &pos))
            return false;
        if (pos + 10 > len)
            return false;
        unsigned type = ((unsigned) msg[pos] << 8) | msg[pos + 1];
        unsigned class = ((unsigned) msg[pos + 2] << 8) | msg[pos + 3];
        unsigned rdlen = ((unsigned) msg[pos + 8] << 8) | msg[pos + 9];
        size_t rdata = pos + 10;
        pos = rdata + rdlen;
        if (pos > len)
            return false;
        if (class != NLIBC_DNS_CLASS_IN || type != NLIBC_DNS_TYPE_PTR ||
                strcasecmp(owner, qname) != 0)
            continue;
        size_t ignored = 0;
        if (nlibc_dns_decode_name(msg, len, rdata, out, out_size, &ignored))
            return true;
    }
    return false;
}

// The GUEST's /etc/hosts in the reverse direction. It comes before DNS here for
// the same reason it does in getaddrinfo: an entry in that file is how a guest
// overrides a name, and a resolver that consulted it only one way round would
// honour the override for connect and ignore it for display.
static bool nlibc_hosts_reverse(const void *raw, int family, char *out, size_t out_size) {
    FILE *f = nlibc_fopen("/etc/hosts", "r");
    if (f == NULL)
        return false;
    size_t width = family == AF_INET6 ? 16 : 4;
    char line[512];
    bool found = false;
    while (!found && fgets(line, sizeof(line), f) != NULL) {
        char *hash = strchr(line, '#');
        if (hash != NULL)
            *hash = '\0';
        char *save = NULL;
        char *addr = strtok_r(line, " \t\r\n", &save);
        if (addr == NULL)
            continue;
        uint8_t bytes[16];
        int af = 0;
        memset(bytes, 0, sizeof(bytes));
        if (nlibc_parse_numeric(addr, family, bytes, &af) != 0 || af != family)
            continue;
        if (memcmp(bytes, raw, width) != 0)
            continue;
        char *name = strtok_r(NULL, " \t\r\n", &save);
        if (name != NULL) {
            snprintf(out, out_size, "%s", name);
            found = true;
        }
    }
    fclose(f);
    return found;
}

// One hostent and everything it points at, in a single block: the heap form is
// then one calloc and one free, and the static form one thread-local object
// rather than a scatter of buffers with different lifetimes. `he` is FIRST on
// purpose -- freehostent is handed that address and casts back.
struct nlibc_hostent {
    struct hostent he;
    bool heap;
    char name[256];
    char *aliases[1];
    char *addrs[NLIBC_DNS_MAX_ADDRS + 1];
    uint8_t raw[NLIBC_DNS_MAX_ADDRS][16];
};

static struct hostent *nlibc_hostent_fill(struct nlibc_hostent *h, const char *name,
        int family, const struct nlibc_addr *addrs, int count) {
    int width = family == AF_INET6 ? 16 : 4;
    if (count > NLIBC_DNS_MAX_ADDRS)
        count = NLIBC_DNS_MAX_ADDRS;
    snprintf(h->name, sizeof(h->name), "%s", name);
    h->aliases[0] = NULL;
    for (int i = 0; i < count; i++) {
        memcpy(h->raw[i], addrs[i].raw, (size_t) width);
        h->addrs[i] = (char *) h->raw[i];
    }
    h->addrs[count] = NULL;
    h->he.h_name = h->name;
    h->he.h_aliases = h->aliases;
    h->he.h_addrtype = family;
    h->he.h_length = width;
    h->he.h_addr_list = h->addrs;
    return &h->he;
}

// name -> addresses, through nlibc_getaddrinfo so the precedence rule lives in
// exactly one place. A hostent carries ONE address family, so a lookup that
// asked for AF_UNSPEC keeps whichever family came back first -- and A is
// emitted before AAAA above, which is the same order a caller walking the list
// would have used anyway.
static int nlibc_host_addrs(const char *name, int family, struct nlibc_addr *out,
        int max, int *out_family, int *error_num) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    int err = nlibc_getaddrinfo(name, NULL, &hints, &res);
    if (err != 0) {
        *error_num = err == NLIBC_EAI_AGAIN ? TRY_AGAIN : HOST_NOT_FOUND;
        return -1;
    }
    int count = 0, af = 0;
    for (struct addrinfo *ai = res; ai != NULL && count < max; ai = ai->ai_next) {
        if (af == 0)
            af = ai->ai_family;
        if (ai->ai_family != af || ai->ai_addr == NULL)
            continue;
        memset(&out[count], 0, sizeof(out[count]));
        out[count].family = af;
        if (af == AF_INET)
            memcpy(out[count].raw, &((struct sockaddr_in *) ai->ai_addr)->sin_addr, 4);
        else
            memcpy(out[count].raw, &((struct sockaddr_in6 *) ai->ai_addr)->sin6_addr, 16);
        count++;
    }
    nlibc_freeaddrinfo(res);
    if (count == 0) {
        *error_num = HOST_NOT_FOUND;
        return -1;
    }
    *out_family = af;
    return count;
}

// The reverse direction, shared by gethostbyaddr and getipnodebyaddr.
static bool nlibc_host_name(const void *addr, int family, char *out, size_t out_size,
        int *error_num) {
    if (nlibc_hosts_reverse(addr, family, out, out_size))
        return true;
    struct nlibc_resolv rc;
    nlibc_read_resolv_conf(&rc);
    char qname[80];
    if (rc.server_count == 0 || !nlibc_reverse_name(addr, family, qname, sizeof(qname))) {
        *error_num = HOST_NOT_FOUND;
        return false;
    }
    uint8_t reply[2048];
    ssize_t n = nlibc_dns_transact(&rc, qname, NLIBC_DNS_TYPE_PTR, reply, sizeof(reply));
    if (n < 0 || !nlibc_dns_ptr_answer(reply, (size_t) n, qname, out, out_size)) {
        *error_num = n == NLIBC_EAI_AGAIN ? TRY_AGAIN : HOST_NOT_FOUND;
        return false;
    }
    return true;
}

// The static-buffer half of the family. Thread-local rather than file-scope,
// which is the lesson getopt taught one level up in this file: a native program
// is a function on a task's thread, so "one copy per process" means two guest
// processes sharing a result.
static __thread struct nlibc_hostent nlibc_he;

struct hostent *nlibc_gethostbyname2(const char *name, int af) {
    if (name == NULL || (af != AF_INET && af != AF_INET6)) {
        h_errno = HOST_NOT_FOUND;
        return NULL;
    }
    struct nlibc_addr addrs[NLIBC_DNS_MAX_ADDRS];
    int family = af, error_num = HOST_NOT_FOUND;
    int count = nlibc_host_addrs(name, af, addrs, NLIBC_DNS_MAX_ADDRS,
            &family, &error_num);
    if (count < 0) {
        h_errno = error_num;
        return NULL;
    }
    memset(&nlibc_he, 0, sizeof(nlibc_he));
    return nlibc_hostent_fill(&nlibc_he, name, family, addrs, count);
}

struct hostent *nlibc_gethostbyname(const char *name) {
    return nlibc_gethostbyname2(name, AF_INET);
}

struct hostent *nlibc_gethostbyaddr(const void *addr, socklen_t len, int af) {
    size_t width = af == AF_INET6 ? 16 : 4;
    if (addr == NULL || (af != AF_INET && af != AF_INET6) || len != (socklen_t) width) {
        h_errno = HOST_NOT_FOUND;
        return NULL;
    }
    char name[256];
    int error_num = HOST_NOT_FOUND;
    if (!nlibc_host_name(addr, af, name, sizeof(name), &error_num)) {
        h_errno = error_num;
        return NULL;
    }
    struct nlibc_addr one;
    memset(&one, 0, sizeof(one));
    one.family = af;
    memcpy(one.raw, addr, width);
    memset(&nlibc_he, 0, sizeof(nlibc_he));
    return nlibc_hostent_fill(&nlibc_he, name, af, &one, 1);
}

// The caller-frees half. `flags` is accepted and not acted on: AI_V4MAPPED and
// AI_ALL ask for a v4 answer dressed up as v6, which this resolver does not
// synthesise, so AF_INET6 here means real AAAA records or nothing. Said out
// loud because silently mapping would be the more dangerous of the two.
struct hostent *nlibc_getipnodebyname(const char *name, int af, int flags,
        int *error_num) {
    int discard = 0;
    if (error_num == NULL)
        error_num = &discard;
    (void) flags;
    *error_num = HOST_NOT_FOUND;
    if (name == NULL || (af != AF_INET && af != AF_INET6))
        return NULL;
    struct nlibc_addr addrs[NLIBC_DNS_MAX_ADDRS];
    int family = af;
    int count = nlibc_host_addrs(name, af, addrs, NLIBC_DNS_MAX_ADDRS,
            &family, error_num);
    if (count < 0)
        return NULL;
    struct nlibc_hostent *h = calloc(1, sizeof(*h));
    if (h == NULL) {
        *error_num = NO_RECOVERY;
        return NULL;
    }
    h->heap = true;
    return nlibc_hostent_fill(h, name, family, addrs, count);
}

struct hostent *nlibc_getipnodebyaddr(const void *addr, size_t len, int af,
        int *error_num) {
    int discard = 0;
    if (error_num == NULL)
        error_num = &discard;
    *error_num = HOST_NOT_FOUND;
    size_t width = af == AF_INET6 ? 16 : 4;
    if (addr == NULL || (af != AF_INET && af != AF_INET6) || len != width)
        return NULL;
    char name[256];
    if (!nlibc_host_name(addr, af, name, sizeof(name), error_num))
        return NULL;
    struct nlibc_hostent *h = calloc(1, sizeof(*h));
    if (h == NULL) {
        *error_num = NO_RECOVERY;
        return NULL;
    }
    h->heap = true;
    struct nlibc_addr one;
    memset(&one, 0, sizeof(one));
    one.family = af;
    memcpy(one.raw, addr, width);
    return nlibc_hostent_fill(h, name, af, &one, 1);
}

// Frees what getipnodeby* returned and NOTHING else. The `heap` flag is what
// makes that safe: a hostent from gethostbyname is the thread-local above, and
// a caller that passes it here -- which the API says it must not, and which a
// program porting between the two families will do sooner or later -- gets a
// no-op instead of free() on a static object.
void nlibc_freehostent(struct hostent *he) {
    if (he == NULL)
        return;
    struct nlibc_hostent *h = (struct nlibc_hostent *) he;   // he is the first member
    if (h->heap)
        free(h);
}
