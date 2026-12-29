#include "fs/sock/sock_internal.h"
#include "fs/net_nf.h"

uint32_t netlink_next_port_id(void) {
    static uint32_t next_port_id = 0x10000;
    static lock_t next_port_id_lock = LOCK_INITIALIZER;
    lock(&next_port_id_lock, 0);
    uint32_t port_id = ++next_port_id;
    unlock(&next_port_id_lock);
    return port_id;
}

// netlink_reply* is read/written by the owning guest thread's own sendmsg/
// recvmsg/poll calls, and (once a socket is subscribed to a multicast group)
// also by the background link-change notifier thread appending spontaneous
// messages -- see netlink_notify_link_change. sock->socket.netlink_reply_lock
// guards all of it; the _locked variants below assume the caller already
// holds it, the public ones take/release it themselves. Never call a public
// variant while already holding the lock (plain non-recursive mutex).

static void netlink_reply_reset_locked(struct fd *sock) {
    free(sock->socket.netlink_reply);
    sock->socket.netlink_reply = NULL;
    sock->socket.netlink_reply_len = 0;
    sock->socket.netlink_reply_off = 0;
    free(sock->socket.netlink_reply_bounds);
    sock->socket.netlink_reply_bounds = NULL;
    sock->socket.netlink_reply_nbounds = 0;
    sock->socket.netlink_reply_bounds_cap = 0;
    // an empty queue takes messages again (Linux's netlink_rcv_wake)
    sock->socket.netlink_congested = false;
}

// Closes the datagram being built, if it has any bytes in it.
//
// A netlink socket is a datagram socket: one recvmsg returns ONE datagram.
// Linux builds a dump one skb per recvmsg -- netlink_dump() runs again on each
// receive, and the call after the last entry yields an skb holding only
// NLMSG_DONE -- so a dump reaches the reader as [entries...] and THEN [DONE].
// Measured on Linux 6.12 for an RTM_GETROUTE dump: recvfrom #1 = 1308 bytes of
// routes, recvfrom #2 = 20 bytes of DONE.
//
// AOK used to hand the whole queue to a single read, DONE included, which is
// not a shape Linux can produce. fastfetch's default-route scan leaves its
// message loop as soon as it finds a zero-metric route -- a break out of the
// wrong loop, its own bug -- and reads again for the DONE it never reached.
// On Linux that read returns the DONE datagram and it finishes; on AOK there
// was nothing left to return and the read blocked for ever. It only became a
// hang in 555: before netlink's blocking receive was implemented that read
// failed at once with EAGAIN, so the module gave up and printed nothing.
//
// A boundary with NETLINK_BOUND_RAW set closes a datagram that is not netlink
// messages at all but bytes from the kernel itself (netlink_deliver_datagram),
// which a receive hands over as they are.
#define NETLINK_BOUND_RAW ((size_t) 1 << (sizeof(size_t) * 8 - 1))

static int netlink_reply_seal_as_locked(struct fd *sock, size_t raw) {
    size_t sealed = sock->socket.netlink_reply_nbounds == 0 ? 0 :
        sock->socket.netlink_reply_bounds[sock->socket.netlink_reply_nbounds - 1] &
        ~NETLINK_BOUND_RAW;
    if (sock->socket.netlink_reply_len == sealed)
        return 0;
    if (sock->socket.netlink_reply_nbounds == sock->socket.netlink_reply_bounds_cap) {
        size_t cap = sock->socket.netlink_reply_bounds_cap == 0 ? 8 :
            sock->socket.netlink_reply_bounds_cap * 2;
        size_t *grown = realloc(sock->socket.netlink_reply_bounds, cap * sizeof(*grown));
        if (grown == NULL)
            return _ENOMEM;
        sock->socket.netlink_reply_bounds = grown;
        sock->socket.netlink_reply_bounds_cap = cap;
    }
    sock->socket.netlink_reply_bounds[sock->socket.netlink_reply_nbounds++] =
        sock->socket.netlink_reply_len | raw;
    return 0;
}

static int netlink_reply_seal_locked(struct fd *sock) {
    return netlink_reply_seal_as_locked(sock, 0);
}

// Where the datagram the reader is positioned in ends: the first boundary past
// netlink_reply_off, or the end of the buffer when the tail is still open.
// *raw says whether that datagram is kernel bytes rather than messages.
static size_t netlink_reply_datagram_end_raw_locked(struct fd *sock, bool *raw) {
    *raw = false;
    for (size_t i = 0; i < sock->socket.netlink_reply_nbounds; i++) {
        size_t bound = sock->socket.netlink_reply_bounds[i];
        if ((bound & ~NETLINK_BOUND_RAW) > sock->socket.netlink_reply_off) {
            *raw = (bound & NETLINK_BOUND_RAW) != 0;
            return bound & ~NETLINK_BOUND_RAW;
        }
    }
    return sock->socket.netlink_reply_len;
}

size_t netlink_reply_datagram_end_locked(struct fd *sock) {
    bool raw;
    return netlink_reply_datagram_end_raw_locked(sock, &raw);
}

void netlink_reply_reset(struct fd *sock) {
    lock(&sock->socket.netlink_reply_lock, 0);
    netlink_reply_reset_locked(sock);
    unlock(&sock->socket.netlink_reply_lock);
}

static int netlink_reply_append_locked(struct fd *sock, const void *data, size_t len) {
    size_t old_len = sock->socket.netlink_reply_len;
    char *new_reply = realloc(sock->socket.netlink_reply, old_len + len);
    if (new_reply == NULL)
        return _ENOMEM;
    memcpy(new_reply + old_len, data, len);
    sock->socket.netlink_reply = new_reply;
    sock->socket.netlink_reply_len = old_len + len;
    return 0;
}

// What the unread queue is charged against SO_RCVBUF: its bytes, and for each
// datagram roughly what Linux's skb costs beyond its data (an sk_buff and its
// shared info, which is what makes Linux's count of small replies so short).
#define NETLINK_DATAGRAM_OVERHEAD 576
#define NETLINK_RCVBUF_DEFAULT 212992

static size_t netlink_reply_charge_locked(struct fd *sock) {
    size_t off = sock->socket.netlink_reply_off;
    size_t len = sock->socket.netlink_reply_len;
    if (off >= len)
        return 0;
    size_t datagrams = 0, sealed = 0;
    size_t n = sock->socket.netlink_reply_nbounds;
    if (n != 0)
        sealed = sock->socket.netlink_reply_bounds[n - 1] & ~NETLINK_BOUND_RAW;
    if (len > sealed)
        datagrams++;    // the one still being built
    for (; n > 0; n--) {
        if ((sock->socket.netlink_reply_bounds[n - 1] & ~NETLINK_BOUND_RAW) <= off)
            break;
        datagrams++;
    }
    return (len - off) + datagrams * NETLINK_DATAGRAM_OVERHEAD;
}

// The request this thread is answering, and what was decided for its reply:
// 0 not yet, 1 kept, -1 dropped. A reply is kept or dropped whole. Linux
// builds a dump a datagram at a time as the reader makes room, so a dump of
// any length gets through a small buffer; AOK builds the whole reply inside
// the sendmsg, and cutting one off where the buffer filled would hand the
// reader a dump with no end. So the question is asked once, of the queue as
// the request found it.
static __thread struct fd *netlink_answering;
static __thread int netlink_answer_admit;

bool netlink_opener_capable(struct user_namespace *user_ns, unsigned cap) {
    return netlink_answering == NULL || fd_ns_capable(netlink_answering, user_ns, cap);
}

// Whether a message for this socket is queued. A receive queue holds what
// SO_RCVBUF allows: past that the message is dropped and the reader told so,
// which is Linux's netlink_attachskb and netlink_overrun for a sender that
// cannot wait, as the kernel answering a request or announcing a change
// cannot. Without it a program that sent requests and never read the
// replies grew this buffer for as long as it cared to.
static bool netlink_reply_admit_locked(struct fd *sock) {
    bool answering = netlink_answering == sock;
    if (answering && netlink_answer_admit != 0)
        return netlink_answer_admit > 0;
    size_t rcvbuf = sock->socket.netlink_rcvbuf != 0 ? sock->socket.netlink_rcvbuf
            : NETLINK_RCVBUF_DEFAULT;
    bool full = sock->socket.netlink_congested || netlink_reply_charge_locked(sock) > rcvbuf;
    if (full && !sock->socket.netlink_no_enobufs) {
        sock->socket.netlink_overrun = true;
        sock->socket.netlink_congested = true;
    }
    if (answering)
        netlink_answer_admit = full ? -1 : 1;
    return !full;
}

// What has been read is dropped from the front of the buffer once it is the
// larger part of it. The buffer is otherwise only emptied when the reader
// catches up, and a reader that is always one message behind never does.
static void netlink_reply_compact_locked(struct fd *sock) {
    size_t off = sock->socket.netlink_reply_off;
    size_t len = sock->socket.netlink_reply_len;
    if (off < 65536 || off < len / 2 || off >= len)
        return;
    memmove(sock->socket.netlink_reply, sock->socket.netlink_reply + off, len - off);
    sock->socket.netlink_reply_len = len - off;
    sock->socket.netlink_reply_off = 0;
    size_t kept = 0;
    for (size_t i = 0; i < sock->socket.netlink_reply_nbounds; i++) {
        size_t bound = sock->socket.netlink_reply_bounds[i];
        size_t end = bound & ~NETLINK_BOUND_RAW;
        if (end <= off)
            continue;
        sock->socket.netlink_reply_bounds[kept++] = (end - off) | (bound & NETLINK_BOUND_RAW);
    }
    sock->socket.netlink_reply_nbounds = kept;
}

// Appends one complete nlmsg (header+payload+padding) atomically under the
// lock, so a background notification can never land its header, get
// interleaved with a guest thread's own append, and corrupt message framing
// -- a fully self-contained nlmsg record is the smallest unit that's safe to
// interleave with others in the reply stream.
static int netlink_append_nlmsg_ex(struct fd *sock, uint16_t type, uint16_t flags,
        uint32_t seq, const void *payload, size_t payload_len,
        bool seal_before, bool seal_after) {
    struct nlmsghdr_ hdr = {
        .nlmsg_len = NLMSG_HDRLEN + payload_len,
        .nlmsg_type = type,
        .nlmsg_flags = flags,
        .nlmsg_seq = seq,
        // Linux route netlink replies are tagged with the destination socket's
        // port ID, and glibc getifaddrs() filters on this value.
        .nlmsg_pid = sock->socket.netlink_port_id,
    };
    lock(&sock->socket.netlink_reply_lock, 0);
    int err = 0;
    if (!netlink_reply_admit_locked(sock))
        goto out;       // dropped; the reader hears of it
    // Under the same lock hold as the append, so a notification from the watch
    // thread cannot land between closing the previous datagram and opening this
    // one.
    if (seal_before) {
        err = netlink_reply_seal_locked(sock);
        if (err < 0)
            goto out;
    }
    err = netlink_reply_append_locked(sock, &hdr, sizeof(hdr));
    if (err < 0)
        goto out;
    if (payload_len != 0) {
        err = netlink_reply_append_locked(sock, payload, payload_len);
        if (err < 0)
            goto out;
    }
    size_t aligned_len = NLMSG_ALIGN(hdr.nlmsg_len);
    size_t pad_len = aligned_len - hdr.nlmsg_len;
    if (pad_len != 0) {
        static const char zeros[NLMSG_ALIGNTO] = {};
        err = netlink_reply_append_locked(sock, zeros, pad_len);
    }
    if (err == 0 && seal_after)
        err = netlink_reply_seal_locked(sock);
    // Wakes a receive blocked on the empty queue (netlink_wait_for_message_
    // locked), whichever thread queued this: a notification from the watch
    // thread, or a reply to a request another thread sent on this socket.
    if (err == 0)
        notify(&sock->socket.netlink_reply_cond);
out:
    unlock(&sock->socket.netlink_reply_lock);
    return err;
}

// A standalone reply, an ACK or a notification is a datagram of its own, the
// way Linux sends each as its own skb. A multi-part dump entry (NLM_F_MULTI)
// instead accumulates into the datagram being built, which netlink_append_done
// closes before adding the DONE.
int netlink_append_nlmsg(struct fd *sock, uint16_t type, uint16_t flags,
        uint32_t seq, const void *payload, size_t payload_len) {
    bool standalone = !(flags & NLM_F_MULTI_);
    return netlink_append_nlmsg_ex(sock, type, flags, seq, payload, payload_len,
            standalone, standalone);
}

// The next part of a dump is the first of another datagram.
void netlink_append_break(struct fd *sock) {
    lock(&sock->socket.netlink_reply_lock, 0);
    (void) netlink_reply_seal_locked(sock);
    unlock(&sock->socket.netlink_reply_lock);
}

int netlink_append_error(struct fd *sock, uint32_t seq,
        const struct nlmsghdr_ *req, int err_code) {
    struct nlmsgerr_ err = {
        .error = err_code,
        .msg = req ? *req : (struct nlmsghdr_) {},
    };
    return netlink_append_nlmsg(sock, NLMSG_ERROR_, 0, seq, &err, sizeof(err));
}

// Whether `fd` is a netlink socket: ENOTSOCK for anything that is not a
// socket, EINVAL for a socket of another family (Linux's
// netlink_getsockbyfilp, which mq_notify asks through).
int netlink_fd_check(struct fd *fd) {
    if (fd->ops != &socket_fdops)
        return _ENOTSOCK;
    if (fd->socket.domain != AF_NETLINK_)
        return _EINVAL;
    return 0;
}

// A datagram from the kernel itself to a netlink socket: mq_notify's
// SIGEV_THREAD cookie (kernel/mqueue.c), which glibc and musl both wait for on
// a netlink socket of their own. Queued as one datagram of its own, and the
// socket's readers and pollers woken.
int netlink_deliver_datagram(struct fd *sock, const void *data, size_t len) {
    if (netlink_fd_check(sock) < 0)
        return _EINVAL;
    lock(&sock->socket.netlink_reply_lock, 0);
    if (!netlink_reply_admit_locked(sock)) {
        unlock(&sock->socket.netlink_reply_lock);
        return 0;
    }
    int err = netlink_reply_seal_locked(sock);
    if (err == 0)
        err = netlink_reply_append_locked(sock, data, len);
    if (err == 0)
        err = netlink_reply_seal_as_locked(sock, NETLINK_BOUND_RAW);
    if (err == 0)
        notify(&sock->socket.netlink_reply_cond);
    unlock(&sock->socket.netlink_reply_lock);
    if (err == 0)
        poll_wakeup(sock, POLL_READ);
    return err;
}

// `status` is what stopped the dump, or 0: Linux says it here, not in an
// NLMSG_ERROR.
int netlink_append_done_ex(struct fd *sock, uint32_t seq, uint16_t flags, int32_t status) {
    // The DONE terminating a dump MUST carry NLM_F_MULTI, like every other
    // part: sd-netlink only recognizes end-of-dump inside its
    // `nlmsg_flags & NLM_F_MULTI` branch (netlink-socket.c), so a bare DONE
    // left the accumulated parts in rqueue_partial_by_serial forever and
    // every sd-netlink link/addr enumeration silently returned NOTHING.
    // That is why systemd-resolved held zero Link objects and answered every
    // query with io.systemd.Resolve.NetworkDown (killing ALL hostname
    // resolution via nsswitch's "resolve [!UNAVAIL=return]"), and why
    // networkctl printed "0 links listed" -- while busybox ip, which doesn't
    // care about the DONE flags, parsed the same bytes fine.
    //
    // Sealed on both sides: the entries queued before it are closed into their
    // own datagram, and the DONE becomes another, which is the [entries][DONE]
    // shape Linux delivers. See netlink_reply_seal_locked.
    return netlink_append_nlmsg_ex(sock, NLMSG_DONE_, NLM_F_MULTI_ | flags, seq,
            &status, sizeof(status), true, true);
}

int netlink_append_done(struct fd *sock, uint32_t seq) {
    return netlink_append_done_ex(sock, seq, 0, 0);
}

static int sock_snapshot_push(struct sock_snapshot *snapshot, struct fd *fd) {
    for (unsigned i = 0; i < snapshot->count; i++) {
        if (snapshot->fds[i] == fd)
            return 0;
    }
    if (snapshot->count == snapshot->cap) {
        unsigned new_cap = snapshot->cap ? snapshot->cap * 2 : 16;
        struct fd **new_fds = realloc(snapshot->fds, sizeof(*new_fds) * new_cap);
        if (new_fds == NULL)
            return _ENOMEM;
        snapshot->fds = new_fds;
        snapshot->cap = new_cap;
    }
    snapshot->fds[snapshot->count++] = fd_retain(fd);
    return 0;
}

// A task's descriptor table, retained, for a walk over every process's
// sockets.
//
// Never a plain blocking lock. The caller holds a task_snapshot, which holds a
// reference on every task in it, and do_exit() takes general_lock and then
// waits for exactly those references to go (exit_wait_needed) -- so blocking
// on the lock of a task that has started to exit waits forever, and so does
// the task. c0ccaed3 found that with four `ktop -b` against fork churn and
// fixed /proc/net's copy of this walk; ss(8)'s sock_diag and bind()'s conflict
// scan went on blocking here. task_lock_unless_exiting skips a task whose exit
// holds the lock -- it is about to close everything it has open -- and waits
// out any other holder, so a live process's sockets do not drop out of a
// listing, or out of the conflict scan, merely because it was busy.
static struct fdtable *sock_task_files_retain(struct task *task) {
    if (!task_lock_unless_exiting(task))
        return NULL;
    struct fdtable *files = NULL;
    if (task->files != NULL)
        files = fdtable_retain(task->files);
    unlock(&task->general_lock);
    return files;
}

void sock_snapshot_release(struct sock_snapshot *snapshot) {
    for (unsigned i = 0; i < snapshot->count; i++)
        fd_close(snapshot->fds[i]);
    free(snapshot->fds);
    *snapshot = (struct sock_snapshot) {};
}

int sock_snapshot_collect(struct sock_snapshot *out, int domain, int type) {
    // The sockets of the reader's own network namespace (kernel/net_ns.h):
    // socket-diag lists no others.
    return sock_snapshot_collect_in(out, current_net_ns(), domain, type);
}

int sock_snapshot_collect_in(struct sock_snapshot *out, struct net_namespace *ns, int domain, int type) {
    struct task_snapshot snapshot = {};
    int err = task_snapshot_collect(&snapshot, false);
    if (err < 0)
        return err;

    for (unsigned i = 0; i < snapshot.count; i++) {
        struct task *task = snapshot.tasks[i];
        if (task == NULL)
            continue;
        struct fdtable *files = sock_task_files_retain(task);
        if (files == NULL)
            continue;
        lock(&files->lock, 0);
        for (fd_t fd_no = 0; (unsigned) fd_no < files->size; fd_no++) {
            struct fd *fd = fdtable_get(files, fd_no);
            if (fd == NULL || fd->ops != &socket_fdops)
                continue;
            if (domain >= 0 && fd->socket.domain != domain)
                continue;
            if (fd->socket.net_ns != ns)
                continue;
            if (type >= 0 && fd->socket.type != type)
                continue;
            if ((domain == AF_INET_ || domain == AF_INET6_) && fd->real_fd < 0)
                continue;
            err = sock_snapshot_push(out, fd);
            if (err < 0)
                break;
        }
        unlock(&files->lock);
        fdtable_release(files);
        if (err < 0)
            break;
    }
    task_snapshot_release(&snapshot);
    return err;
}

// Every socket is an adhoc descriptor (sock_fd_adopt, and the netlink and
// restore paths beside it), and adhoc_fd_create gives each one its own inode
// number: the one fstat reports and /proc/<pid>/fd/N spells socket:[N]. This
// used to answer fd->inode or fd->fake_inode -- neither of which a socket has
// (they are the path-opened and fakefs identities) -- and fell through to the
// struct fd's own ADDRESS, a number that matched nothing any process could
// see. lsof and ss join their tables to processes on exactly this number, so
// `lsof -i` found no sockets at all and `ss -p` could name no process.
unsigned long sock_inode(const struct fd *sock) {
    return (unsigned long) sock->stat.inode;
}

// Linux's sock_i_uid: the socket inode's owner -- its creator, or whoever
// fchown'd it since (sockfs_setattr carries a chown to sk_uid). Both the
// /proc/net tables and sock_diag reported the READER's uid instead, so every
// row claimed to belong to whoever was looking.
uid_t_ sock_uid(const struct fd *sock) {
    return sock->stat.uid;
}

int sock_recv_queue(struct fd *sock) {
    // Message bytes, as Linux counts them (unix_inq_len), not the frames
    // they travel in on the host (see struct unix_seqpacket_hdr).
    if (sock_is_unix_seqpacket(sock)) {
        int queued = unix_seqpacket_queued_bytes(sock);
        return queued > 0 ? queued : 0;
    }
    int bytes = 0;
    if (sock->real_fd >= 0 && ioctl(sock->real_fd, FIONREAD, &bytes) == 0 && bytes > 0)
        return bytes;
    return 0;
}

bool sock_inet_names(struct fd *sock, struct sockaddr_storage *local, struct sockaddr_storage *peer, bool *has_peer) {
    memset(local, 0, sizeof(*local));
    memset(peer, 0, sizeof(*peer));
    *has_peer = false;
    if (sock->real_fd < 0 || sock->socket.ckpt_hungup)
        return false;
    bool emulated = sock->socket.net_emul;
    uint_t len;
    if (sock->socket.bind_deferred) {
        len = sock->socket.deferred_addr_len;
        memcpy(local, sock->socket.deferred_addr, len < sizeof(*local) ? len : sizeof(*local));
    } else if (emulated) {
        static const uint8_t none[16];
        net_emul_write_addr(sock, local, &len, sock->socket.domain == AF_INET6_, none, 0);
    } else {
        socklen_t host_len = sizeof(*local);
        if (getsockname(sock->real_fd, (struct sockaddr *) local, &host_len) < 0)
            return false;
        if (sock->socket.inet_nat_bound && local->ss_family == AF_INET) {
            ((struct sockaddr_in *) local)->sin_addr.s_addr = sock->socket.inet_nat_bound_addr;
            ((struct sockaddr_in *) local)->sin_port = sock->socket.inet_nat_bound_port;
        }
        net_main_local_name(sock, local);
    }

    if (emulated) {
        *has_peer = sock->socket.net_emul_dest_port != 0 && sock->socket.net_emul_peer_set;
        if (*has_peer)
            net_emul_write_addr(sock, peer, &len, sock->socket.net_emul_peer_v6, sock->socket.net_emul_peer_addr,
                    sock->socket.net_emul_icmp ? 0 : sock->socket.net_emul_dest_port);
        return true;
    }
    socklen_t host_len = sizeof(*peer);
    *has_peer = getpeername(sock->real_fd, (struct sockaddr *) peer, &host_len) == 0 || net_stack_connecting(sock);
    if (*has_peer && sock->socket.inet_nat_peer && peer->ss_family == AF_INET) {
        ((struct sockaddr_in *) peer)->sin_addr.s_addr = sock->socket.inet_nat_peer_addr;
        ((struct sockaddr_in *) peer)->sin_port = sock->socket.inet_nat_peer_port;
    }
    if (*has_peer)
        net_main_peer_name(sock, peer);
    return true;
}

// Whether Linux would list this socket in /proc/net/{tcp,udp}* and sock_diag
// at all. Both walk the protocol's lookup tables, and a socket is in them only
// while something can find it: a TCP socket while it is listening or
// connected -- never one that was only created, or is bound but not yet
// listening, which is TCP_CLOSE -- and a UDP socket once it has a port. Every
// open socket used to be listed, as 0.0.0.0:0 in state 07 until then.
bool sock_inet_is_listed(int type, int state, const struct sockaddr *local) {
    if (type == SOCK_STREAM_)
        return state != 7;
    if (local->sa_family == AF_INET)
        return ((const struct sockaddr_in *) local)->sin_port != 0;
    if (local->sa_family == AF_INET6)
        return ((const struct sockaddr_in6 *) local)->sin6_port != 0;
    return false;
}

bool inet_bind_info_from_sockaddr(const struct sockaddr *sa, struct inet_bind_info *info) {
    if (sa == NULL || info == NULL)
        return false;
    memset(info, 0, sizeof(*info));
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;
        info->family = AF_INET;
        info->port = sin->sin_port;
        info->addr.v4 = sin->sin_addr;
        info->wildcard = sin->sin_addr.s_addr == htonl(INADDR_ANY);
        return info->port != 0;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;
        info->family = AF_INET6;
        info->port = sin6->sin6_port;
        info->addr.v6 = sin6->sin6_addr;
        info->scope_id = sin6->sin6_scope_id;
        info->wildcard = IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr);
        return info->port != 0;
    }
    return false;
}

// How Linux classes an address for the comparison below: an IPv4 socket's
// address counts as a v4-mapped one.
enum inet_bind_kind { INET_BIND_ANY6, INET_BIND_MAPPED, INET_BIND_OTHER6 };

static enum inet_bind_kind inet_bind_kind(const struct inet_bind_info *info) {
    if (info->family == AF_INET)
        return INET_BIND_MAPPED;
    if (info->wildcard)
        return INET_BIND_ANY6;
    return IN6_IS_ADDR_V4MAPPED(&info->addr.v6) ? INET_BIND_MAPPED : INET_BIND_OTHER6;
}

// The IPv4 address a socket receives on (sk_rcv_saddr), network order: 0 is
// the wildcard. An IPv6 socket on a real IPv6 address has none; Linux gives
// it a placeholder no IPv4 bind can equal, and so does this.
static uint32_t inet_bind_rcv_saddr4(const struct inet_bind_info *info, bool *none) {
    *none = false;
    if (info->family == AF_INET)
        return info->addr.v4.s_addr;
    if (info->wildcard)
        return 0;
    if (IN6_IS_ADDR_V4MAPPED(&info->addr.v6)) {
        uint32_t v4;
        memcpy(&v4, &info->addr.v6.s6_addr[12], sizeof(v4));
        return v4;
    }
    *none = true;
    return 0;
}

// Would `sk` (the socket binding) and `sk2` (one already bound) receive on an
// overlapping address? Linux's inet_rcv_saddr_equal with wildcards matched, as
// its bind-conflict check calls it: ipv4_rcv_saddr_equal for an IPv4 `sk`,
// ipv6_rcv_saddr_equal for an IPv6 one. The two families meet here, which the
// version before this did not allow for at all: it compared only sockets of
// one family, so a dual-stack [::] listener and an IPv4 bind on the same port
// never conflicted, and whichever of the two the host preferred for an IPv4
// connection got it -- 127.0.0.1:P bound by one user over another user's
// [::]:P listener took every loopback connection. The rule is not symmetric
// in Linux and is not here: checked row by row against 6.12
// (tests/manual/inet_bind_conflict.c).
static bool inet_bind_addr_overlaps(const struct inet_bind_info *sk, const struct inet_bind_info *sk2) {
    if (sk->port != sk2->port)
        return false;
    bool none1, none2;
    uint32_t a1 = inet_bind_rcv_saddr4(sk, &none1);
    uint32_t a2 = inet_bind_rcv_saddr4(sk2, &none2);
    bool sk2_v6only = sk2->family == AF_INET6 && sk2->v6only;
    if (sk->family == AF_INET) {
        // An IPv6 socket on a real IPv6 address ([::1]) never collides with
        // an IPv4 bind, not even 0.0.0.0 and not even without IPV6_V6ONLY.
        // (Read literally, ipv4_rcv_saddr_equal says the wildcard does; 6.12
        // says otherwise, and 6.12 is what this follows.)
        if (sk2_v6only || none2)
            return false;
        return a1 == a2 || a1 == 0 || a2 == 0;
    }
    enum inet_bind_kind k1 = inet_bind_kind(sk), k2 = inet_bind_kind(sk2);
    if (k1 == INET_BIND_MAPPED && k2 == INET_BIND_MAPPED) {
        if (sk2_v6only)
            return false;
        return a1 == a2 || a1 == 0 || a2 == 0;
    }
    if (k1 == INET_BIND_ANY6 && k2 == INET_BIND_ANY6)
        return true;
    if (k2 == INET_BIND_ANY6 && !(sk2_v6only && k1 == INET_BIND_MAPPED))
        return true;
    if (k1 == INET_BIND_ANY6 && !(sk->v6only && k2 == INET_BIND_MAPPED))
        return true;
    if (sk2->family == AF_INET6)
        return memcmp(&sk->addr.v6, &sk2->addr.v6, sizeof(sk->addr.v6)) == 0 &&
            sk->scope_id == sk2->scope_id;
    return false;
}

bool sock_host_v6only(struct fd *sock) {
#ifdef IPV6_V6ONLY
    int on = 0;
    socklen_t on_len = sizeof(on);
    if (sock->socket.domain == AF_INET6_ && sock->real_fd >= 0 &&
            getsockopt(sock->real_fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, &on_len) == 0)
        return on != 0;
#endif
    return false;
}

// The address `other` holds as the guest sees it, if it holds one that a
// bind can collide with.
bool sock_bound_inet_info(struct fd *other, struct inet_bind_info *info) {
    struct sockaddr_storage addr = {};
    socklen_t addr_len = sizeof(addr);
    if (other->socket.bind_deferred) {
        // A DEFERRED bind counts, and has to: it holds the slot from the
        // guest's point of view while deliberately not holding it on the
        // host, so the host can no longer be the thing that reports the
        // conflict. Its address comes from what bind() was told, because the
        // host does not have one for it yet.
        addr_len = other->socket.deferred_addr_len;
        if (addr_len > sizeof(addr))
            addr_len = sizeof(addr);
        memcpy(&addr, other->socket.deferred_addr, addr_len);
    } else if (other->socket.inet_nat_bound) {
        // On the host this one sits on 127.0.0.1:<ephemeral>; the endpoint
        // the guest bound is the one a second bind collides with.
        struct sockaddr_in *sin = (struct sockaddr_in *) &addr;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = other->socket.inet_nat_bound_addr;
        sin->sin_port = other->socket.inet_nat_bound_port;
    } else if (other->socket.type == SOCK_STREAM_ && !other->socket.listening &&
            !other->socket.inet_bound) {
        // Of the TCP sockets the host holds, only a listener and one that
        // bind() named occupy the slot. (The second was left to the host,
        // whose rule is BSD's: SO_REUSEADDR on the newcomer alone let it bind
        // a different address of a port somebody had bound and not yet
        // listened on, and whichever of the two listened first kept it.)
        // An established/accepted connection's local address happens to
        // match its listener's (getsockname() on an accepted socket returns
        // the same local port), so counting those would have any live
        // connection -- e.g. the very ssh session used to restart sshd --
        // block a fresh bind() on that port.
        return false;
    } else if (getsockname(other->real_fd, (struct sockaddr *) &addr, &addr_len) < 0) {
        return false;
    } else {
        net_main_local_name(other, &addr);
    }
    if (!inet_bind_info_from_sockaddr((const struct sockaddr *) &addr, info))
        return false;
    info->v6only = sock_host_v6only(other);
    return true;
}

// Linux's bind conflict rule (inet_bind_conflict for TCP, udp_lib_lport_inuse
// for UDP), over every socket of the caller's network namespace. `candidate`
// is the address `sock` is binding, or is bound to and about to listen on.
//
// Two sockets on overlapping addresses of one port conflict unless
//   - both have SO_REUSEADDR and the one already there is not listening, or
//   - both have SO_REUSEPORT and were bound by the same effective uid.
//
// The host cannot be left to answer this. Every guest user is the same host
// user, so Darwin's own "a different user may not take this port" does
// nothing here, and its rules are BSD's besides: SO_REUSEADDR on the new
// socket alone lets a specific address bind over a wildcard one, TCP or UDP,
// and the more specific socket then receives. Between two guest users that is
// one taking the other's connections.
bool sock_bound_inet_conflicts(struct fd *sock, const struct inet_bind_info *candidate) {
    struct task_snapshot snapshot = {};
    bool conflict = false;
    if (task_snapshot_collect(&snapshot, false) < 0)
        return false;

    for (unsigned i = 0; i < snapshot.count && !conflict; i++) {
        struct task *task = snapshot.tasks[i];
        if (task == NULL)
            continue;
        struct fdtable *files = sock_task_files_retain(task);
        if (files == NULL)
            continue;
        lock(&files->lock, 0);
        for (fd_t fd_no = 0; (unsigned) fd_no < files->size; fd_no++) {
            struct fd *other = fdtable_get(files, fd_no);
            if (other == NULL || other == sock || other->ops != &socket_fdops)
                continue;
            // An address in another network namespace is another address
            // (kernel/net_ns.h): a sandbox's recorded bind takes no port
            // from anyone outside it.
            if (other->socket.net_ns != sock->socket.net_ns)
                continue;
            if ((other->socket.domain != AF_INET_ && other->socket.domain != AF_INET6_) ||
                    other->socket.type != sock->socket.type ||
                    other->real_fd < 0) {
                continue;
            }
            struct inet_bind_info other_info = {};
            if (!sock_bound_inet_info(other, &other_info))
                continue;
            if (!inet_bind_addr_overlaps(candidate, &other_info))
                continue;
            if (sock->socket.reuseaddr && other->socket.reuseaddr &&
                    !(other->socket.type == SOCK_STREAM_ && other->socket.listening))
                continue;
            // Linux has required identical socket euid across an
            // SO_REUSEPORT group since v3.9, precisely so an unprivileged user
            // cannot join a root daemon's port and take its connections.
            if (sock->socket.reuseport && other->socket.reuseport &&
                    sock->socket.bind_euid == other->socket.bind_euid)
                continue;
            conflict = true;
            break;
        }
        unlock(&files->lock);
        fdtable_release(files);
    }
    task_snapshot_release(&snapshot);
    return conflict;
}

int sock_tcp_state(struct fd *sock) {
    if (net_stack_connecting(sock))
        return 2;
#if defined(__APPLE__)
    struct tcp_connection_info conn_info;
    socklen_t conn_info_size = sizeof(conn_info);
    if (getsockopt(sock->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &conn_info, &conn_info_size) == 0) {
        // Darwin's TCPS_* (netinet/tcp_fsm.h, which iOS does not ship) in
        // order, as Linux's TCP_* numbers.
        static const uint8_t tcp_state_table[] = {
            7,  // TCPS_CLOSED
            10, // TCPS_LISTEN
            2,  // TCPS_SYN_SENT
            3,  // TCPS_SYN_RECEIVED
            1,  // TCPS_ESTABLISHED
            8,  // TCPS_CLOSE_WAIT
            4,  // TCPS_FIN_WAIT_1
            11, // TCPS_CLOSING
            9,  // TCPS_LAST_ACK
            5,  // TCPS_FIN_WAIT_2
            6,  // TCPS_TIME_WAIT
        };
        const int state = sock_darwin_tcp_state(sock, conn_info.tcpi_state);
        if (state < (int) sizeof(tcp_state_table))
            return tcp_state_table[state];
    }
#elif defined(__linux__)
    // A Linux host numbers its states exactly as the guest expects, and knows
    // the ones the fallback below cannot see (a connect still in SYN_SENT has
    // no peer yet, and would read as closed).
    struct tcp_info info;
    socklen_t info_size = sizeof(info);
    if (getsockopt(sock->real_fd, IPPROTO_TCP, TCP_INFO, &info, &info_size) == 0 &&
            info.tcpi_state != 0)
        return info.tcpi_state;
#endif
    // The fallback: listen()'s own record (Darwin has no SO_ACCEPTCONN to
    // ask), then whether there is a peer.
    if (sock->socket.listening)
        return 10;
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    if (getpeername(sock->real_fd, (struct sockaddr *) &peer, &len) == 0)
        return 1;
    return 7;
}

static int diag_unix_state(struct fd *fd) {
    // listen()'s own record, as getsockopt(SO_ACCEPTCONN) answers the guest.
    // This asked the host instead, and Darwin has no SO_ACCEPTCONN at all
    // (ENOPROTOOPT), so no unix listener was ever TCP_LISTEN here: `ss -xl`
    // listed none, and plain `ss -x` hid them as closed.
    if (fd->socket.listening)
        return 10;
    if (fd->socket.unix_peer != NULL)
        return 1;
    return 7;
}

static int diag_copy_to_iov(struct iovec *iov, size_t iovlen, size_t offset,
        const void *src, size_t len) {
    const char *src_bytes = src;
    for (size_t i = 0; i < iovlen && len != 0; i++) {
        if (offset >= iov[i].iov_len) {
            offset -= iov[i].iov_len;
            continue;
        }
        size_t chunk = iov[i].iov_len - offset;
        if (chunk > len)
            chunk = len;
        memcpy((char *) iov[i].iov_base + offset, src_bytes, chunk);
        src_bytes += chunk;
        len -= chunk;
        offset = 0;
    }
    return len == 0 ? 0 : _EINVAL;
}

static size_t diag_iov_capacity(const struct iovec *iov, size_t iovlen) {
    size_t len = 0;
    for (size_t i = 0; i < iovlen; i++)
        len += iov[i].iov_len;
    return len;
}

uint32_t unix_socket_next_id(void) {
    static uint32_t next_id = 0;
    static lock_t next_id_lock = LOCK_INITIALIZER;
    lock(&next_id_lock, 0);
    uint32_t id = ++next_id;
    unlock(&next_id_lock);
    return id;
}

static int netlink_append_inet_diag(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const struct inet_diag_req_v2_ *req) {
    int type = -1;
    if (req->sdiag_protocol == IPPROTO_TCP)
        type = SOCK_STREAM_;
    else if (req->sdiag_protocol == IPPROTO_UDP)
        type = SOCK_DGRAM_;
    else
        return netlink_append_error(sock, req_hdr->nlmsg_seq, req_hdr, _EOPNOTSUPP);

    struct sock_snapshot entries = {};
    int err = sock_snapshot_collect(&entries, req->sdiag_family, type);
    if (err < 0) {
        sock_snapshot_release(&entries);
        return err;
    }

    for (unsigned i = 0; i < entries.count; i++) {
        struct fd *fd = entries.fds[i];
        struct sockaddr_storage local, peer;
        bool has_peer;
        if (!sock_inet_names(fd, &local, &peer, &has_peer))
            continue;
        int state = type == SOCK_STREAM_ ? sock_tcp_state(fd) : (has_peer ? 1 : 7);
        if (!sock_inet_is_listed(type, state, (const struct sockaddr *) &local))
            continue;
        if (req->idiag_states != 0 && !(req->idiag_states & (1u << state)))
            continue;

        struct inet_diag_msg_ msg = {};
        msg.idiag_family = req->sdiag_family;
        msg.idiag_state = state;
        msg.idiag_uid = sock_uid(fd);
        msg.idiag_inode = sock_inode(fd);
        msg.idiag_rqueue = sock_recv_queue(fd);
        msg.id.idiag_cookie[0] = 0xffffffffu;
        msg.id.idiag_cookie[1] = 0xffffffffu;

        if (req->sdiag_family == AF_INET_ && local.ss_family == AF_INET) {
            struct sockaddr_in *local4 = (struct sockaddr_in *) &local;
            msg.id.idiag_sport = local4->sin_port;
            msg.id.idiag_src[0] = local4->sin_addr.s_addr;
            if (has_peer && peer.ss_family == AF_INET) {
                struct sockaddr_in *peer4 = (struct sockaddr_in *) &peer;
                msg.id.idiag_dport = peer4->sin_port;
                msg.id.idiag_dst[0] = peer4->sin_addr.s_addr;
            }
        } else if (req->sdiag_family == AF_INET6_ && local.ss_family == AF_INET6) {
            struct sockaddr_in6 *local6 = (struct sockaddr_in6 *) &local;
            memcpy(msg.id.idiag_src, &local6->sin6_addr, sizeof(local6->sin6_addr));
            msg.id.idiag_sport = local6->sin6_port;
            if (has_peer && peer.ss_family == AF_INET6) {
                struct sockaddr_in6 *peer6 = (struct sockaddr_in6 *) &peer;
                memcpy(msg.id.idiag_dst, &peer6->sin6_addr, sizeof(peer6->sin6_addr));
                msg.id.idiag_dport = peer6->sin6_port;
            }
        } else {
            continue;
        }

        err = netlink_append_nlmsg(sock, SOCK_DIAG_BY_FAMILY_, NLM_F_MULTI_,
                req_hdr->nlmsg_seq, &msg, sizeof(msg));
        if (err < 0)
            break;
    }

    if (err >= 0)
        err = netlink_append_done(sock, req_hdr->nlmsg_seq);
    sock_snapshot_release(&entries);
    return err;
}

static int netlink_append_unix_diag(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const struct unix_diag_req_ *req) {
    struct sock_snapshot entries = {};
    int err = sock_snapshot_collect(&entries, AF_LOCAL_, -1);
    if (err < 0) {
        sock_snapshot_release(&entries);
        return err;
    }

    for (unsigned i = 0; i < entries.count; i++) {
        struct fd *fd = entries.fds[i];
        struct unix_diag_msg_ msg = {};
        msg.udiag_family = AF_LOCAL_;
        msg.udiag_type = fd->socket.type;
        msg.udiag_state = diag_unix_state(fd);
        msg.udiag_ino = sock_inode(fd);
        msg.udiag_cookie[0] = 0xffffffffu;
        msg.udiag_cookie[1] = 0xffffffffu;
        if (req->udiag_states != 0 && !(req->udiag_states & (1u << msg.udiag_state)))
            continue;

        err = netlink_append_nlmsg(sock, SOCK_DIAG_BY_FAMILY_, NLM_F_MULTI_,
                req_hdr->nlmsg_seq, &msg, sizeof(msg));
        if (err < 0)
            break;
    }

    if (err >= 0)
        err = netlink_append_done(sock, req_hdr->nlmsg_seq);
    sock_snapshot_release(&entries);
    return err;
}

static int netlink_handle_diag_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    if (hdr->nlmsg_type != SOCK_DIAG_BY_FAMILY_)
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);
    // A private network namespace is shown none of the machine's sockets
    // (kernel/net_ns.h), and its own are not listed yet.
    if (sock->socket.net_ns != NULL)
        return netlink_append_done(sock, hdr->nlmsg_seq);

    if (payload_len < 1)
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);

    uint8_t family = *(const uint8_t *) payload;
    if (family == AF_INET_ || family == AF_INET6_) {
        if (payload_len < sizeof(struct inet_diag_req_v2_))
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
        return netlink_append_inet_diag(sock, hdr, payload);
    }
    if (family == AF_LOCAL_) {
        if (payload_len < sizeof(struct unix_diag_req_))
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
        return netlink_append_unix_diag(sock, hdr, payload);
    }
    return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);
}

// Find a top-level netlink attribute by type (NLA_F_NESTED/NET_BYTEORDER
// flags masked off, like the kernel's nla_find).
const struct nlattr_ *netlink_attr_find(const void *attrs, size_t len, uint16_t type) {
    size_t off = 0;
    while (off + sizeof(struct nlattr_) <= len) {
        const struct nlattr_ *attr = (const struct nlattr_ *) ((const char *) attrs + off);
        if (attr->nla_len < sizeof(*attr) || off + attr->nla_len > len)
            break;
        if ((attr->nla_type & 0x3fff) == type)
            return attr;
        off += NLA_ALIGN(attr->nla_len);
    }
    return NULL;
}

// Compare a string attribute's payload against str, tolerating a missing
// terminating NUL (like the kernel's nla_strcmp).
bool netlink_attr_streq(const struct nlattr_ *attr, const char *str) {
    size_t data_len = attr->nla_len - sizeof(*attr);
    const char *data = (const char *) (attr + 1);
    size_t str_len = strlen(str);
    // EVERY trailing NUL, not one, which is what lib/nlattr.c's nla_strcmp
    // does ("while (attrlen > 0 && buf[attrlen - 1] == '\0') attrlen--").
    //
    // A sender may put the true length in nla_len, or the 4-byte-aligned one
    // -- the payload is padded either way and the kernel accepts both. iotop
    // reports the true length, so stripping a single NUL was enough for it and
    // the divergence sat here unnoticed. atopacctd reports the aligned length,
    // so "TASKSTATS\0" arrived as "TASKSTATS\0\0\0", one strip left eleven
    // bytes against nine, and the lookup answered ENOENT for the one family
    // AOK does implement. atop's postinst then hung: "receive NETLINK family,
    // errno -2", and dpkg wedged behind it.
    while (data_len > 0 && data[data_len - 1] == '\0')
        data_len--;
    return data_len == str_len && memcmp(data, str, str_len) == 0;
}

static void netlink_taskstats_from_io(struct taskstats_ *ts, struct task_io_counters *io) {
    ts->read_char = atomic_load_explicit(&io->rchar, memory_order_relaxed);
    ts->write_char = atomic_load_explicit(&io->wchar, memory_order_relaxed);
    ts->read_syscalls = atomic_load_explicit(&io->syscr, memory_order_relaxed);
    ts->write_syscalls = atomic_load_explicit(&io->syscw, memory_order_relaxed);
    ts->read_bytes = atomic_load_explicit(&io->read_bytes, memory_order_relaxed);
    ts->write_bytes = atomic_load_explicit(&io->write_bytes, memory_order_relaxed);
    ts->cancelled_write_bytes = atomic_load_explicit(&io->cancelled_write_bytes, memory_order_relaxed);
    ts->blkio_count = atomic_load_explicit(&io->blkio_count, memory_order_relaxed);
    ts->blkio_delay_total = atomic_load_explicit(&io->blkio_delay_ns, memory_order_relaxed);
}

// "0-7", "0,2-3", "4". Linux parses this with cpulist_parse and fails EINVAL
// on anything else; we only need to agree about what is nonsense.
static bool netlink_cpumask_is_sane(const char *data, size_t len) {
    size_t n = len;
    while (n > 0 && data[n - 1] == '\0')
        n--;
    if (n == 0)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = data[i];
        if ((c < '0' || c > '9') && c != '-' && c != ',')
            return false;
    }
    return true;
}

static int netlink_taskstats_fill(pid_t_ id, bool tgid, struct taskstats_ *ts) {
    memset(ts, 0, sizeof(*ts));
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task(id);
    if (task == NULL) {
        unlock(&pids_lock);
        return _ESRCH;
    }
    struct task_io_counters io = {};
    if (tgid) {
        struct tgroup *group = task->group;
        task_io_counters_add(&io, &group->io_dead);
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links)
            task_io_counters_add(&io, &thread->io);
        ts->ac_pid = group->leader->pid;
    } else {
        task_io_counters_add(&io, &task->io);
        ts->ac_pid = task->pid;
    }
    ts->version = TASKSTATS_VERSION_;
    // Parent PROCESS: Linux's bacct_add_tsk uses task_tgid_nr_ns(real_parent),
    // which every thread shares. See sys_getppid() for why ->pid is wrong here,
    // and task_process_parent for why a thread's own ->parent is.
    //
    // As the requester has them, numbers and ids alike: bacct_add_tsk's pid
    // namespace and user namespace are the caller's (fill_stats_for_pid), so
    // a parent its pid namespace has no number for is 0. (The records sent
    // to exit listeners are the initial namespace's: taskstats_exit fills
    // them with init_pid_ns and init_user_ns, as below.)
    // (Translated once pids_lock is let go: the namespace lookups take it.)
    struct task *parent = task_process_parent(task);
    pid_t_ machine_ppid = parent != NULL ? parent->tgid : 0;
    ts->ac_uid = current_uid_shown(task->uid);
    ts->ac_gid = current_gid_shown(task->gid);
    // comm changes only at exec/prctl and is fixed-size; an unlocked copy can
    // at worst be torn between two names, never overrun (ac_comm is larger
    // and pre-zeroed).
    memcpy(ts->ac_comm, task->comm, sizeof(task->comm));
    unlock(&pids_lock);
    ts->ac_pid = (uint32_t) current_pid_shown_or_zero((pid_t_) ts->ac_pid);
    ts->ac_ppid = machine_ppid != 0 ? (uint32_t) current_pid_shown_or_zero(machine_ppid) : 0;
    netlink_taskstats_from_io(ts, &io);
    return 0;
}

static int netlink_append_taskstats(struct fd *sock, const struct nlmsghdr_ *hdr,
        bool tgid, uint32_t id, const struct taskstats_ *ts) {
    char payload[GENL_HDRLEN_ + NLA_ALIGN(sizeof(struct nlattr_)) * 3 + 8 + sizeof(*ts) + 16] = {};
    struct genlmsghdr_ *genl = (struct genlmsghdr_ *) payload;
    genl->cmd = TASKSTATS_CMD_NEW_;
    genl->version = TASKSTATS_GENL_VERSION_;
    size_t len = GENL_HDRLEN_;

    // Nested TASKSTATS_TYPE_AGGR_{PID,TGID} containing {PID/TGID, STATS}.
    // No NLA_F_NESTED flag: the kernel builds this with nla_nest_start_noflag
    // and iotop switches on the raw nla_type.
    struct nlattr_ *aggr = (struct nlattr_ *) (payload + len);
    size_t aggr_start = len;
    len += sizeof(*aggr);
    int err = netlink_append_attr_raw(payload, sizeof(payload), &len,
            tgid ? TASKSTATS_TYPE_TGID_ : TASKSTATS_TYPE_PID_, &id, sizeof(id));
    if (err < 0)
        return err;
    err = netlink_append_attr_raw(payload, sizeof(payload), &len,
            TASKSTATS_TYPE_STATS_, ts, sizeof(*ts));
    if (err < 0)
        return err;
    aggr->nla_type = tgid ? TASKSTATS_TYPE_AGGR_TGID_ : TASKSTATS_TYPE_AGGR_PID_;
    aggr->nla_len = (uint16_t) (len - aggr_start);
    return netlink_append_nlmsg(sock, GENL_FAMILY_TASKSTATS_, 0, hdr->nlmsg_seq, payload, len);
}

// ---- exit records pushed to registered listeners -------------------------
//
// Staged in thread-local storage between collect and broadcast, because the
// two halves cannot run in the same place: the record has to be taken inside
// do_exit's locked region, where the dying task's fields are still there to
// read, and delivered outside it, because delivery ends in poll_wakeup() and
// that must not be reached holding a pid or task lock. TLS rather than a
// parameter so struct taskstats_ stays private to this file, and it is safe
// because both halves run on the exiting task's own thread, in one function.
static __thread struct taskstats_ netlink_taskstats_exit_staged;

bool netlink_taskstats_exit_collect(struct task *leader, const struct rusage_ *ru,
        dword_t status) {
    if (leader == NULL || ru == NULL)
        return false;
    // Nothing listening: this is the usual answer and must cost almost nothing,
    // because it is asked for every process that exits.
    bool any = false;
    lock(&netlink_notify_registry_lock, 0);
    struct fd *sock;
    list_for_each_entry(&netlink_notify_registry, sock, socket.netlink_notify_link) {
        if (sock->socket.netlink_taskstats_listener) { any = true; break; }
    }
    unlock(&netlink_notify_registry_lock);
    if (!any)
        return false;

    struct taskstats_ *ts = &netlink_taskstats_exit_staged;
    memset(ts, 0, sizeof(*ts));
    ts->version = TASKSTATS_VERSION_;
    ts->ac_pid = leader->pid;
    ts->ac_ppid = leader->parent != NULL ? leader->parent->tgid : 0;
    ts->ac_uid = leader->uid;
    ts->ac_gid = leader->gid;
    ts->ac_exitcode = status;
    memcpy(ts->ac_comm, leader->comm, sizeof(leader->comm));
    // taskstats counts CPU and elapsed time in MICROseconds, unlike acct's
    // AHZ ticks -- same two numbers, two different units, and mixing them up
    // is the easiest mistake in this area.
    ts->ac_utime = (uint64_t) ru->utime.sec * 1000000 + ru->utime.usec;
    ts->ac_stime = (uint64_t) ru->stime.sec * 1000000 + ru->stime.usec;
    uint64_t now_ticks = guest_uptime_ticks();
    uint64_t start_ticks = leader->start_time_ticks;
    uint64_t elapsed_ticks = now_ticks > start_ticks ? now_ticks - start_ticks : 0;
    ts->ac_etime = elapsed_ticks * (1000000 / 100);   // 100 Hz ticks -> usec
    struct timespec now = guest_clock_now(CLOCK_REALTIME_, CLOCK_REALTIME);
    ts->ac_btime = (uint32_t) (now.tv_sec - (long) (elapsed_ticks / 100));
    ts->ac_minflt = ru->minflt;
    ts->ac_majflt = ru->majflt;
    ts->hiwater_rss = ru->maxrss;
    struct task_io_counters io = {};
    task_io_counters_add(&io, &leader->group->io_dead);
    netlink_taskstats_from_io(ts, &io);
    return true;
}

void netlink_taskstats_exit_broadcast(void) {
    struct fd *candidates[NETLINK_NOTIFY_MAX_CANDIDATES];
    size_t n = 0;
    lock(&netlink_notify_registry_lock, 0);
    struct fd *sock;
    list_for_each_entry(&netlink_notify_registry, sock, socket.netlink_notify_link) {
        if (!sock->socket.netlink_taskstats_listener)
            continue;
        struct fd *retained = fd_retain_if_live(sock);
        if (retained == NULL)
            continue;
        if (n < NETLINK_NOTIFY_MAX_CANDIDATES)
            candidates[n++] = retained;
        else
            fd_close(retained);
    }
    unlock(&netlink_notify_registry_lock);

    // An unsolicited record, so there is no request to answer: sequence 0, the
    // way the kernel's own taskstats_exit send does.
    //
    // AGGR_PID, not AGGR_TGID. taskstats_exit() builds the PID aggregate for
    // every exiting task and only ADDS a TGID one when a thread group dies,
    // so an ordinary single-threaded process -- which is what a listener sees
    // almost all of the time -- arrives as AGGR_PID. Measured on Linux 6.12:
    // a forked child exiting 3 came back as AGGR_PID with exitcode 768.
    struct nlmsghdr_ synthetic = {};
    for (size_t i = 0; i < n; i++) {
        netlink_append_taskstats(candidates[i], &synthetic, false,
                netlink_taskstats_exit_staged.ac_pid,
                &netlink_taskstats_exit_staged);
        poll_wakeup(candidates[i], POLL_READ);
        fd_close(candidates[i]);
    }
}

static int netlink_handle_generic_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct genlmsghdr_))
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
    const struct genlmsghdr_ *genl = (const struct genlmsghdr_ *) payload;
    const void *attrs = (const char *) payload + GENL_HDRLEN_;
    size_t attrs_len = payload_len - GENL_HDRLEN_;

    if (hdr->nlmsg_type == GENL_ID_CTRL_) {
        if (genl->cmd != CTRL_CMD_GETFAMILY_)
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);
        const struct nlattr_ *name = netlink_attr_find(attrs, attrs_len, CTRL_ATTR_FAMILY_NAME_);
        if (name == NULL)
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
        // Family names are capped at GENL_NAMSIZ (16); real kernels fail
        // policy validation with EINVAL before the lookup even happens.
        if (name->nla_len - sizeof(*name) > 16)
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
        // TASKSTATS is the only family we implement; anything else resolves
        // like an unregistered family so callers fall back cleanly.
        if (!netlink_attr_streq(name, TASKSTATS_GENL_NAME_))
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _ENOENT);

        char reply[GENL_HDRLEN_ + 5 * 8 + 16] = {};
        struct genlmsghdr_ *rgenl = (struct genlmsghdr_ *) reply;
        rgenl->cmd = CTRL_CMD_NEWFAMILY_;
        rgenl->version = 2;
        size_t len = GENL_HDRLEN_;
        uint16_t family_id = GENL_FAMILY_TASKSTATS_;
        uint32_t version = TASKSTATS_GENL_VERSION_;
        uint32_t hdrsize = 0;
        // The real TASKSTATS_CMD_ATTR_MAX, which includes the two cpumask
        // attributes. Advertising 2 said the family could not do the thing it
        // can now do.
        uint32_t maxattr = TASKSTATS_CMD_ATTR_DEREGISTER_CPUMASK_;
        // Attribute order matters and must match the kernel's ctrl_fill_info
        // (NAME first, then ID): iotop doesn't scan attrs by type, it grabs
        // the second attribute and expects it to be CTRL_ATTR_FAMILY_ID.
        int err = netlink_append_attr_raw(reply, sizeof(reply), &len,
                CTRL_ATTR_FAMILY_NAME_, TASKSTATS_GENL_NAME_, sizeof(TASKSTATS_GENL_NAME_));
        if (err >= 0)
            err = netlink_append_attr_raw(reply, sizeof(reply), &len,
                    CTRL_ATTR_FAMILY_ID_, &family_id, sizeof(family_id));
        if (err >= 0)
            err = netlink_append_attr_raw(reply, sizeof(reply), &len,
                    CTRL_ATTR_VERSION_, &version, sizeof(version));
        if (err >= 0)
            err = netlink_append_attr_raw(reply, sizeof(reply), &len,
                    CTRL_ATTR_HDRSIZE_, &hdrsize, sizeof(hdrsize));
        if (err >= 0)
            err = netlink_append_attr_raw(reply, sizeof(reply), &len,
                    CTRL_ATTR_MAXATTR_, &maxattr, sizeof(maxattr));
        if (err < 0)
            return err;
        return netlink_append_nlmsg(sock, GENL_ID_CTRL_, 0, hdr->nlmsg_seq, reply, len);
    }

    if (hdr->nlmsg_type == GENL_FAMILY_TASKSTATS_) {
        // The kernel registers taskstats ops with GENL_ADMIN_PERM
        // (CAP_NET_ADMIN) since CVE-2011-2494; genl_rcv_msg fails them with
        // EPERM for unprivileged callers.
        if (!current_capable(CAP_NET_ADMIN_) || !netlink_opener_capable(NULL, CAP_NET_ADMIN_))
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EPERM);
        if (genl->cmd != TASKSTATS_CMD_GET_)
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);

        // Registering/deregistering as an exit listener. Checked BEFORE the
        // pid/tgid requirement below, because these carry neither -- which is
        // why they used to fall through to its EINVAL, and why atopacctd said
        // "unexpected error on NETLINK: Invalid argument ... switching to
        // polling mode" against a kernel that had the family it had just
        // successfully resolved.
        //
        // The mask itself is parsed only far enough to reject nonsense. AOK
        // has no per-CPU taskstats queues to attach to: a record is delivered
        // to every listener, and a listener that asked for a subset would get
        // the same records a real kernel would send it for the CPU the process
        // happened to die on. Storing a mask we could not honour would be a
        // decoration.
        const struct nlattr_ *reg = netlink_attr_find(attrs, attrs_len,
                TASKSTATS_CMD_ATTR_REGISTER_CPUMASK_);
        const struct nlattr_ *dereg = netlink_attr_find(attrs, attrs_len,
                TASKSTATS_CMD_ATTR_DEREGISTER_CPUMASK_);
        if (reg != NULL || dereg != NULL) {
            const struct nlattr_ *mask = reg != NULL ? reg : dereg;
            if (mask->nla_len <= sizeof(*mask))
                return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
            if (!netlink_cpumask_is_sane((const char *) (mask + 1),
                        mask->nla_len - sizeof(*mask)))
                return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
            lock(&netlink_notify_registry_lock, 0);
            sock->socket.netlink_taskstats_listener = (reg != NULL);
            unlock(&netlink_notify_registry_lock);
            // Linux acknowledges only when asked to; an unsolicited reply
            // would be read as the first exit record.
            if (hdr->nlmsg_flags & NLM_F_ACK_)
                return netlink_append_error(sock, hdr->nlmsg_seq, hdr, 0);
            return 0;
        }

        bool tgid = false;
        const struct nlattr_ *id_attr = netlink_attr_find(attrs, attrs_len, TASKSTATS_CMD_ATTR_PID_);
        if (id_attr == NULL) {
            id_attr = netlink_attr_find(attrs, attrs_len, TASKSTATS_CMD_ATTR_TGID_);
            tgid = true;
        }
        if (id_attr == NULL || id_attr->nla_len < sizeof(*id_attr) + sizeof(uint32_t))
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
        uint32_t id;
        memcpy(&id, id_attr + 1, sizeof(id));
        struct taskstats_ ts;
        int err = netlink_taskstats_fill((pid_t_) id, tgid, &ts);
        if (err < 0)
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, err);
        return netlink_append_taskstats(sock, hdr, tgid, id, &ts);
    }

    // Unknown family id: same as sending to an unregistered genl family.
    return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _ENOENT);
}

// Kernel-global audit status, like the real audit subsystem's. Starts (and
// effectively stays) disabled: AUDIT_SET is accepted and echoed back by
// AUDIT_GET so an auditd that registers itself sees coherent state, but no
// records are ever generated or delivered -- exactly how a CONFIG_AUDIT=y
// kernel behaves before/without an enabled audit daemon.
static struct audit_status_ audit_state;
static pthread_mutex_t audit_state_lock = PTHREAD_MUTEX_INITIALIZER;

// Minimal NETLINK_AUDIT, mirroring kernel audit_receive_msg with auditing
// off. The consumers that matter are libaudit clients (PAM, login/su,
// shadow, sshd, dbus): audit_open() must succeed, and audit_send() --
// which sets NLM_F_ACK and blocks in check_ack() -- must get a real ACK,
// with user messages (AUDIT_USER*) silently accepted and dropped the same
// way Linux drops them when audit_enabled is off.
static int netlink_handle_audit_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    uint16_t type = hdr->nlmsg_type;
    // netlink_rcv_skb skips control messages (< NLMSG_MIN_TYPE) silently.
    if (type < NLMSG_MIN_TYPE_)
        return 0;

    bool user_msg = type == AUDIT_USER_ ||
        (type >= AUDIT_FIRST_USER_MSG_ && type <= AUDIT_LAST_USER_MSG_) ||
        (type >= AUDIT_FIRST_USER_MSG2_ && type <= AUDIT_LAST_USER_MSG2_);
    switch (type) {
        case AUDIT_LIST_:
        case AUDIT_ADD_:
        case AUDIT_DEL_:
            // Removed legacy binary rule API; kernel audit_netlink_ok says
            // EOPNOTSUPP before even checking permissions.
            return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);
        case AUDIT_GET_:
        case AUDIT_SET_:
        case AUDIT_GET_FEATURE_:
        case AUDIT_SET_FEATURE_:
        case AUDIT_ADD_RULE_:
        case AUDIT_DEL_RULE_:
        case AUDIT_LIST_RULES_:
        case AUDIT_TRIM_:
        case AUDIT_MAKE_EQUIV_:
        case AUDIT_TTY_GET_:
        case AUDIT_TTY_SET_:
        case AUDIT_SIGNAL_INFO_:
            break;
        default:
            if (!user_msg)
                // audit_netlink_ok's default: bad message type.
                return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
            break;
    }
    // Control needs CAP_AUDIT_CONTROL, user messages CAP_AUDIT_WRITE, of the
    // sender and of the socket's opener.
    unsigned audit_cap = user_msg ? CAP_AUDIT_WRITE_ : CAP_AUDIT_CONTROL_;
    if (!current_capable(audit_cap) || !netlink_opener_capable(NULL, audit_cap))
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EPERM);

    int err = 0;
    if (type == AUDIT_GET_) {
        pthread_mutex_lock(&audit_state_lock);
        struct audit_status_ s = audit_state;
        pthread_mutex_unlock(&audit_state_lock);
        s.mask = 0;
        err = netlink_append_nlmsg(sock, AUDIT_GET_, 0, hdr->nlmsg_seq, &s, sizeof(s));
    } else if (type == AUDIT_SET_) {
        // Kernel copies min(sizeof, data_len) and applies mask-gated fields.
        struct audit_status_ s = {};
        memcpy(&s, payload, payload_len < sizeof(s) ? payload_len : sizeof(s));
        pthread_mutex_lock(&audit_state_lock);
        if (s.mask & AUDIT_STATUS_ENABLED_)
            audit_state.enabled = s.enabled;
        if (s.mask & AUDIT_STATUS_FAILURE_)
            audit_state.failure = s.failure;
        if (s.mask & AUDIT_STATUS_PID_)
            audit_state.pid = s.pid;
        if (s.mask & AUDIT_STATUS_RATE_LIMIT_)
            audit_state.rate_limit = s.rate_limit;
        if (s.mask & AUDIT_STATUS_BACKLOG_LIMIT_)
            audit_state.backlog_limit = s.backlog_limit;
        pthread_mutex_unlock(&audit_state_lock);
    } else if (type == AUDIT_GET_FEATURE_) {
        struct audit_features_ f = { .vers = 1 };
        err = netlink_append_nlmsg(sock, AUDIT_GET_FEATURE_, 0, hdr->nlmsg_seq, &f, sizeof(f));
    } else if (user_msg) {
        // Accepted and dropped: Linux does the same for user messages when
        // audit_enabled is off (audit_receive_msg returns 0 without logging).
    } else {
        // Remaining control ops (rules, tty, signal-info, ...) belong to a
        // rule engine we don't have; fail them the way an old kernel fails
        // ops it doesn't implement rather than pretending they worked.
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);
    }
    if (err < 0)
        return err;
    if (hdr->nlmsg_flags & NLM_F_ACK_)
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, 0);
    return 0;
}

int netlink_handle_sendmsg(struct fd *sock, const struct msghdr *msg) {
    int iovlen = msg->msg_iovlen;
    if (iovlen < 0)
        return _EINVAL;
    size_t req_len = 0;
    for (int i = 0; i < iovlen; i++)
        req_len += msg->msg_iov[i].iov_len;
    char *req = malloc(req_len);
    if (req == NULL)
        return _ENOMEM;
    size_t offset = 0;
    for (int i = 0; i < iovlen; i++) {
        memcpy(req + offset, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
        offset += msg->msg_iov[i].iov_len;
    }

    // Do NOT reset the reply buffer here. A real netlink socket queues
    // replies per-request; a sender that pipelines several requests before
    // reading any acks (sd-netlink's loopback_setup fires RTM_NEWADDR
    // 127.0.0.1, RTM_NEWADDR ::1, RTM_SETLINK IFF_UP back-to-back, then
    // collects the three acks in seq order) must find ALL of them. The old
    // reset-on-every-sendmsg discarded the unread acks of every request but
    // the last, so systemd waited forever for the first ack -- observed as
    // PID 1 permanently polling its rtnetlink fd before spawning a single
    // child. Replies accumulate; recvmsg's drain path already resets the
    // buffer once everything is consumed.
    int err = 0;
    offset = 0;
    // (Whose requests may be a batch, that is one.)
    if (sock->socket.protocol == NETLINK_NETFILTER_) {
        netlink_answering = sock;
        netlink_answer_admit = 0;
        err = netlink_handle_netfilter(sock, req, req_len);
        netlink_answering = NULL;
        offset = req_len;
    }
    while (offset + sizeof(struct nlmsghdr_) <= req_len) {
        struct nlmsghdr_ *hdr = (struct nlmsghdr_ *) (req + offset);
        // What is not a message ends the datagram, and nobody is told
        // (netlink_rcv_skb). iproute2 sends a dump request with 128 bytes of
        // zeroes behind it, and took the EINVAL these used to be answered with
        // for the answer to its next request: no `ip addr flush` ever worked.
        if (hdr->nlmsg_len < sizeof(*hdr) || hdr->nlmsg_len > req_len - offset)
            break;
        const void *payload = req + offset + NLMSG_HDRLEN;
        size_t payload_len = hdr->nlmsg_len - NLMSG_HDRLEN;
        // One request's reply is kept or dropped as a whole: see
        // netlink_reply_admit_locked. The request is carried out either way,
        // as Linux carries it out and loses the answer.
        netlink_answering = sock;
        netlink_answer_admit = 0;
        if (sock->socket.protocol == NETLINK_ROUTE_)
            err = netlink_handle_route_request(sock, hdr, payload, payload_len);
        else if (sock->socket.protocol == NETLINK_GENERIC_)
            err = netlink_handle_generic_request(sock, hdr, payload, payload_len);
        else if (sock->socket.protocol == NETLINK_AUDIT_)
            err = netlink_handle_audit_request(sock, hdr, payload, payload_len);
        else
            err = netlink_handle_diag_request(sock, hdr, payload, payload_len);
        netlink_answering = NULL;
        if (err < 0)
            break;
        offset += NLMSG_ALIGN(hdr->nlmsg_len);
    }
    free(req);
    // The replies are news to a thread polling this socket. The watch thread's
    // notifications already say so (netlink_notify_deliver_link); a request's
    // replies did not, so a poll or epoll_wait in another thread found them
    // only at its next periodic recheck -- measured ~700ms late, where Linux
    // wakes it at once. A receive blocked in another thread needs no help:
    // netlink_append_nlmsg notifies it. No lock of ours is held here, which
    // poll_wakeup requires.
    lock(&sock->socket.netlink_reply_lock, 0);
    bool queued = sock->socket.netlink_reply_off < sock->socket.netlink_reply_len;
    unlock(&sock->socket.netlink_reply_lock);
    if (queued)
        poll_wakeup(sock, POLL_READ);
    return err < 0 ? err : (int) req_len;
}

// A blocking receive with nothing queued waits for a message, as Linux's
// skb_recv_datagram does. It used to fail with EAGAIN at once, whatever
// O_NONBLOCK and MSG_DONTWAIT said. Request/response never noticed, because a
// request's replies are queued inside its own sendmsg; a program waiting for
// multicast notifications did: iproute2's rtnl_listen() retries on EAGAIN, so
// `ip monitor` spun at 100% CPU instead of sleeping.
//
// wait_for, like every in-process reader (eventfd, inotify, fifos): it wakes
// for netlink_append_nlmsg's notify, for a signal, and for a checkpoint freeze,
// and it waits in slices, so a lost wake costs at most a second rather than
// the wait. Call with netlink_reply_lock held and the queue empty; returns 0
// once something is queued, still holding the lock.
//
// SO_RCVTIMEO is Linux's sk_rcvtimeo: EAGAIN when it runs out, and a zero one
// (what a negative timeval sets) never waits at all. A signal is EINTR; the
// caller decides whether SA_RESTART may restart it, which it may not when a
// timeout is armed (signal(7)).
static int netlink_wait_for_message_locked(struct fd *sock) {
    bool timed = sock->socket.netlink_rcvtimeo_set;
    struct timespec left = sock->socket.netlink_rcvtimeo;
    if (timed && !timespec_positive(left))
        return _EAGAIN;
    struct timespec deadline = timed ? timed_wait_deadline(left) : (struct timespec) {};
    for (;;) {
        if (timed) {
            left = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
            if (!timespec_positive(left))
                left = (struct timespec) {0};
        }
        int err = wait_for(&sock->socket.netlink_reply_cond,
                &sock->socket.netlink_reply_lock, timed ? &left : NULL);
        // A message first, whatever else ended the wait:
        // __skb_wait_for_more_packets looks at the queue before it asks about
        // signals, and the signal is still delivered on the way out.
        if (sock->socket.netlink_reply_off < sock->socket.netlink_reply_len)
            return 0;
        if (err == _ETIMEDOUT)
            return _EAGAIN;
        // wait_for's _EINTR also means a bare SIGUSR1 poke landed: the
        // address-space barrier pokes every sibling that is not io_block when
        // another thread maps or unmaps memory, and the poke marks the wait
        // interrupted. Measured before this check, a thread of a process whose
        // other threads ran guest code and called mmap got EINTR ~100ms into
        // its receive, with no signal sent. Only a signal or a freeze ends the
        // wait; the same test wait_for itself makes, so the next call cannot
        // come straight back with the same answer.
        if (err < 0 && (task_wake_signal_pending() || checkpoint_freeze_pending())) {
            if (timed)
                timed_wait_interrupted(deadline);
            return err;
        }
    }
}

int netlink_handle_recvmsg(struct fd *sock, struct msghdr *msg, int fake_flags) {
    // Asked before the lock: sock_getflags takes none, but nothing here needs
    // the flags under it either.
    bool may_wait = !(fake_flags & MSG_DONTWAIT_) && !(fd_getflags(sock) & O_NONBLOCK_);
    bool timed = false;
    // A reference of this call's own while it waits. Nothing else holds the
    // socket for a syscall, so a close() from another thread would free it
    // under the sleeping reader; with this the close only drops the table's
    // reference and the last one goes when the receive returns, as Linux's
    // fput does.
    struct fd *held = NULL;
    lock(&sock->socket.netlink_reply_lock, 0);
    size_t available = 0;
    bool peek = (fake_flags & MSG_PEEK_) != 0;
    bool want_trunc_len = (fake_flags & MSG_TRUNC_) != 0;
    size_t capacity = diag_iov_capacity(msg->msg_iov, msg->msg_iovlen);
    int ret;
    // Something was dropped for want of room: said once, before anything
    // that was kept is handed over (Linux's sock_error at the head of
    // skb_recv_datagram).
    if (sock->socket.netlink_overrun) {
        sock->socket.netlink_overrun = false;
        ret = _ENOBUFS;
        goto out;
    }
    if (sock->socket.netlink_reply_off >= sock->socket.netlink_reply_len) {
        if (!may_wait) {
            ret = _EAGAIN;
            goto out;
        }
        held = fd_retain_if_live(sock);
        if (held == NULL) {
            ret = _EBADF;
            goto out;
        }
        timed = sock->socket.netlink_rcvtimeo_set;
        ret = netlink_wait_for_message_locked(sock);
        if (ret < 0)
            goto out;
    }
    bool raw = false;
    size_t datagram_end = netlink_reply_datagram_end_raw_locked(sock, &raw);
    available = datagram_end - sock->socket.netlink_reply_off;
    // No capacity==0 early-out here: a zero-length read must still fall
    // through to the loop below, which truncate-AND-CONSUMES the first
    // message (Linux datagram semantics: a recv always eats the datagram,
    // however small the buffer), and must still fill msg_name. sd-netlink
    // depends on both: it peeks with an empty iov to size the datagram
    // while checking the SENDER address -- an early-out that skipped the
    // msg_name fill handed it uninitialized garbage for nl_pid, it
    // declared the message "from untrusted PORT, ignoring", and its drop
    // (another empty-iov recvmsg, flags=0) then consumed nothing, leaving
    // the same message at the head of the queue forever: resolved spun
    // peek/drop/peek at 100% CPU until its start timeout.

    size_t copied = 0;
    size_t reply_off = sock->socket.netlink_reply_off;
    while (reply_off < datagram_end) {
        size_t left = datagram_end - reply_off;
        struct nlmsghdr_ *hdr = (struct nlmsghdr_ *)
            (sock->socket.netlink_reply + reply_off);
        // Not netlink messages: the kernel's own raw datagrams -- mq_notify's
        // SIGEV_THREAD cookie (kernel/mqueue.c) -- carry no header at all, and
        // Linux hands every datagram over as bytes. The cookie's zero length
        // field used to spin this loop for ever, copying nothing each time
        // round. What fits is copied as it is, and so is anything whose
        // header does not describe a message inside the datagram.
        if (raw || left < sizeof(struct nlmsghdr_) || hdr->nlmsg_len < sizeof(struct nlmsghdr_) ||
                hdr->nlmsg_len > left) {
            size_t n = left;
            if (copied + n > capacity)
                n = capacity - copied;
            int err = diag_copy_to_iov(msg->msg_iov, msg->msg_iovlen, copied,
                    sock->socket.netlink_reply + reply_off, n);
            if (err < 0) {
                ret = err;
                goto out;
            }
            copied += n;
            reply_off += n;
            break;
        }
        size_t msg_len = NLMSG_ALIGN(hdr->nlmsg_len);
        if (copied != 0 && copied + msg_len > capacity)
            break;
        if (copied == 0 && msg_len > capacity) {
            msg->msg_flags |= MSG_TRUNC;
            msg_len = capacity;
        }
        int err = diag_copy_to_iov(msg->msg_iov, msg->msg_iovlen, copied,
                sock->socket.netlink_reply + reply_off, msg_len);
        if (err < 0) {
            ret = err;
            goto out;
        }
        copied += msg_len;
        reply_off += NLMSG_ALIGN(hdr->nlmsg_len);
        if (msg_len < NLMSG_ALIGN(hdr->nlmsg_len))
            break;
        if (copied == capacity)
            break;
    }

    // Whatever is left of THIS datagram does not survive the read, so the
    // reader is told it was truncated -- including on a peek, as Linux does.
    if (reply_off < datagram_end)
        msg->msg_flags |= MSG_TRUNC;

    if (msg->msg_name != NULL) {
        struct sockaddr_nl_ name = {
            .nl_family = AF_NETLINK_,
            .nl_pid = 0,
            .nl_groups = 0,
        };
        size_t copy_len = msg->msg_namelen;
        if (copy_len > sizeof(name))
            copy_len = sizeof(name);
        if (copy_len != 0)
            memcpy(msg->msg_name, &name, copy_len);
        msg->msg_namelen = sizeof(name);
    }
    // Linux datagram semantics: a receive eats the whole datagram, however
    // little of it fit. Advancing only to reply_off would hand the untaken tail
    // of a truncated batch back as a datagram of its own on the next read.
    if (!peek)
        sock->socket.netlink_reply_off = datagram_end;
    if (!peek && sock->socket.netlink_reply_off >= sock->socket.netlink_reply_len)
        netlink_reply_reset_locked(sock);
    else if (!peek)
        netlink_reply_compact_locked(sock);
    if ((msg->msg_flags & MSG_TRUNC) && want_trunc_len)
        ret = (int) available;
    else
        ret = (int) copied;
out:
    unlock(&sock->socket.netlink_reply_lock);
    // Outside the lock: signal_should_restart_syscall takes sighand->lock.
    // socket_intr_errno's decision, for the timeout this wait kept itself.
    if (ret == _EINTR)
        ret = timed ? signal_eintr_no_restart(ret) : signal_restart_or_eintr(ret);
    if (getenv("ISH_NETLINK_DIAG") != NULL)
        printk("NLDIAG: recvmsg pid=%d flags=%#x cap=%zu avail=%zu ret=%d trunc=%d\n",
               current->pid, fake_flags, capacity, available, ret,
               !!(msg->msg_flags & MSG_TRUNC));
    // Last, and nothing may touch the socket after it: if the guest closed it
    // while this waited, this is the close.
    if (held != NULL)
        fd_close(held);
    return ret;
}

int netlink_sockaddr_write(guest_addr_t sockaddr_addr, const void *sockaddr, uint_t *sockaddr_len) {
    uint_t actual_len = sizeof(struct sockaddr_nl_);
    uint_t copy_len = *sockaddr_len;
    if (copy_len > actual_len)
        copy_len = actual_len;
    if (copy_len != 0)
        if (user_write(sockaddr_addr, sockaddr, copy_len))
            return _EFAULT;
    *sockaddr_len = actual_len;
    return 0;
}
