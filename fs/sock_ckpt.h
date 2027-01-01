#ifndef FS_SOCK_CKPT_H
#define FS_SOCK_CKPT_H

// What a checkpoint records about a socket, and what it takes to build one
// again. Deliberately plain integers and bytes: this struct goes into the
// image verbatim, and kernel/checkpoint.c includes this header rather than
// fs/sock.h so that no part of the socket layer's system headers reaches it.
//
// The model is sockrestart's, not a photograph. A host socket cannot outlive
// the process that owned it -- and on iOS it does not even outlive a
// suspension, because the system tears connected sockets down while the app is
// frozen (see fs/sock/file.c's ENOTCONN->ECONNRESET translation). So what travels
// is enough to REBUILD, and a connection that cannot be rebuilt comes back
// hung up rather than costing the whole session.

#include <stdint.h>

struct fd;

#define SOCK_CKPT_ADDR_MAX 128

enum sock_ckpt_state {
    // Created, never bound and never connected: socket() again and that is all.
    SOCK_CKPT_FRESH = 0,
    // Bound to an address, not listening. Rebuilt by bind()ing it again.
    SOCK_CKPT_BOUND,
    // Listening, with the backlog listen() was given.
    SOCK_CKPT_LISTEN,
    // Netlink: AOK emulates these entirely (real_fd < 0), so there is no host
    // object to lose and the rebuild is exact.
    SOCK_CKPT_NETLINK,
    // Connected, or anything this version cannot rebuild. Comes back as a
    // descriptor whose peer is gone: reads give EOF, writes give EPIPE, and
    // poll reports POLLIN|POLLHUP so a select loop wakes, reads the EOF and
    // closes -- which is what programs already do when a peer disappears.
    SOCK_CKPT_HUNGUP,
    // An AF_LOCAL socket CONNECTED to another socket in the image -- a
    // socketpair, or either side of a connect/accept -- rebuilt as a connected
    // pair when both ends' records have been read. pair_cookie names the pair
    // (the same from either end) and pair_end which end this is. Hanging these
    // up was the rule for a peer outside the image, and it was wrong for one
    // inside: udevd's worker socketpair came back hung up, reported
    // EPOLLIN|EPOLLHUP for ever, and udevd spun on it. What each end had
    // queued to read travels ahead of its record (sock_ckpt_queued) and is
    // sent back into it from the other end (sock_ckpt_requeue).
    SOCK_CKPT_PAIR,
    // A packet socket (fs/sock/packet.c), with the address it was bound to. The link it
    // heard belongs to the run that ended: it comes back told that the network is down,
    // with its filter and no ring.
    SOCK_CKPT_PACKET,
};

struct sock_ckpt_desc {
    uint32_t state;          // enum sock_ckpt_state
    uint32_t domain;         // GUEST numbers (AF_INET_ &c), not the host's
    uint32_t type;
    uint32_t protocol;
    uint32_t backlog;        // SOCK_CKPT_LISTEN
    uint32_t netlink_port_id;
    uint32_t netlink_groups;
    uint32_t nonblock;
    uint32_t addr_len;       // 0 when there is no address to put back
    // Its network namespace (its inode, 0 for the initial one), and for one with a
    // private one's emulation (fs/sock/net_emul.c), what that keeps.
    uint64_t net_ns;
    uint32_t net_emul, net_icmp, net_icmp_filter, net_v6only;
    uint32_t by_tun;         // it is of a tun of ours, and not the host's (fs/sock/net_main.c)
    // Two things, by domain, because they are never both needed:
    //
    //   AF_INET/AF_INET6 -- the bound address in HOST layout, as getsockname
    //     gave it (or as bind() was told, for a bind AOK has deferred). It
    //     only ever travels back to bind(), so it is never converted.
    //
    //   AF_UNIX -- the GUEST path the socket is bound to, exactly as the guest
    //     passed it to bind(), abstract names included (leading NUL, and
    //     addr_len is then the real length rather than a strlen). The host
    //     path is useless on the way back: it is an ishsock name allocated
    //     per run, so the rebuild replays the bind by guest path instead.
    uint8_t addr[SOCK_CKPT_ADDR_MAX];
    // SOCK_CKPT_PAIR only.
    uint64_t pair_cookie;
    uint32_t pair_end;
    // This end's own credentials and its peer's (SO_PEERCRED), which a pair
    // rebuilt during a restore would otherwise take from whoever rebuilt it.
    int32_t cred_pid;
    uint32_t cred_uid, cred_gid;
    int32_t peer_pid;
    uint32_t peer_uid, peer_gid;
    uint32_t peer_cred_valid;

    // What setsockopt put on it. A rebuilt socket is a new host socket and a
    // new struct fd, so every option not recorded here came back at its
    // default -- SO_PASSCRED off under a syslog daemon that asked for its
    // senders' credentials, a buffer size a program had raised, timestamps it
    // had turned on. The ones AOK keeps itself (passcred, and the
    // Linux-shaped buffer sizes getsockopt reports) are copied; the ones the
    // host keeps (the host buffer sizes) are read off the old
    // host socket and set on the new one.
    uint32_t passcred;
    uint32_t so_rcvbuf, so_sndbuf, so_rcvbuf_set, so_sndbuf_set;
    int32_t host_rcvbuf, host_sndbuf;
    // The rest of what the host keeps, as it gave them (host_options[] in
    // fs/sock/ckpt.c, in order; len 0 for none), and of what AOK does.
    struct { uint32_t len; uint8_t value[16]; } host[32];
    struct {
        uint32_t reuseaddr, reuseport, ip_recverr, ipv6_recverr, ip_retopts;
        uint32_t icmp6_filter_valid, icmp6_filter[8];
        uint32_t defer_accept, syncnt, linger2, window_clamp, user_timeout;
        uint32_t quickack, quickack_set, maxseg, fastopen;
        uint32_t priority, mark, busy_poll, busy_poll_budget, prefer_busy_poll;
        uint32_t no_check, incoming_cpu, peek_off;
        uint32_t netlink_rcvbuf, netlink_sndbuf, rcvtimeo_set, sndtimeo_set;
        int64_t rcvtimeo_ns, sndtimeo_ns;       // netlink's; the host has the others
        char congestion[16], device[16];
    } own;
    // Those of fs/sock/opttab.c's table that were set.
    uint32_t kept_count;
    struct { uint32_t level, option; int64_t value; } kept[64];
    // The multicast groups it was in (struct sock_mcast, fs/sock/mcast.c).
    uint32_t mcast_count;
    int32_t mcast_if;
    struct { uint32_t v6, kind, ifindex, ifaddr; uint8_t group[16], source[16]; } mcast[32];

    // A UDP, ICMP or packet socket's filter (struct sock_filter_op). One longer than this lets nothing in
    // after a restore: better deaf than hearing what it asked not to.
    uint32_t filter_count;
    struct { uint16_t code; uint8_t jt, jf; uint32_t k; } filter[128];
    int32_t packet_option[32];  // what setsockopt(SOL_PACKET) set, by its number

    // A bound AF_LOCAL socket's filesystem node: its mode, owner and group.
    // The bind is replayed, which makes a NEW node with the restoring task's
    // umask and root's ownership -- and a daemon that made its socket
    // world-writable after binding it (rsyslogd's /dev/log, 0666) was left
    // with 0755. Every sender that was not root then got EACCES, which AOK's
    // built-in /dev/log sink turned into a silent success: logins logged
    // nothing, and nothing said so.
    uint32_t node_known, node_mode, node_uid, node_gid;

    // An AF_LOCAL socket whose peer has closed still names it.
    uint32_t shut;          // fd->socket.shut, an AF_LOCAL one's
    uint32_t peer_left, peer_left_len;
    uint8_t peer_left_name[108];

    // An AF_LOCAL datagram socket's number, if it has a name, and that of the one it is
    // connected to; `dgram_set` with no peer is connected to one that has closed.
    uint32_t dgram_id, dgram_peer, dgram_set;
};

// Fill *out from a socket that is frozen. Returns 0, or a negative errno if
// this descriptor is not a socket at all.
int sock_ckpt_describe(struct fd *sock, struct sock_ckpt_desc *out);
// Where the node of one bound to a path is, from the machine's root; or NULL.
const char *sock_ckpt_name_at(const struct fd *sock);
// Its network namespace: NULL for the initial one, or for what is no socket.
struct net_namespace;
struct net_namespace *sock_ckpt_net_ns(const struct fd *fd);
// A new host socket under a TCP socket's descriptor, with its options: what connect()
// to AF_UNSPEC needs, which Darwin has no other way to do. What it was in is reset.
int sock_ckpt_renew_tcp(struct fd *sock);
// Put a rebuilt socket's options back (the fields above). For every rebuilt
// socket, whatever its state.
void sock_ckpt_apply_options(struct fd *sock, const struct sock_ckpt_desc *desc);
// SOCK_CKPT_PAIR: both ends of a connected pair, made from either end's
// description. Each end is then given its own name, credentials and flags by
// sock_ckpt_apply_pair_end as its own record is read.
int sock_ckpt_rebuild_pair(const struct sock_ckpt_desc *desc,
                           struct fd **end0, struct fd **end1);
// Once every socket is back: local datagram sockets are connected to whom they were to.
// Or, with false, that is given up.
void sock_ckpt_dgrams_meet(bool connect);
// What waited at a local datagram socket with a name.
int sock_ckpt_requeue_named(struct fd *sock, const char *blob, size_t len);
void sock_ckpt_apply_pair_end(struct fd *sock, const struct sock_ckpt_desc *desc);
// SOCK_CKPT_PAIR: what is queued to be READ at this end, as a sequence of
// [uint32 length][bytes] messages -- one for a stream, one per datagram -- and
// on the far side, those messages put back by sending them from the peer end.
// The running original is left exactly as it was: a stream is peeked, and a
// datagram queue is drained and sent straight back from the peer.
char *sock_ckpt_queued(struct fd *sock, size_t *len);
int sock_ckpt_requeue(struct fd *from_peer, const char *blob, size_t len);
// And when both ends have theirs, what either had shut is shut again.
void sock_ckpt_pair_shut(struct fd *end);

// Build the socket again. Returns a struct fd the caller owns and installs
// itself -- NOT installed in any descriptor table, because the restore puts it
// at a particular number in a particular process. NULL with *err set on
// failure; a socket that cannot be rebuilt comes back hung up rather than
// failing.
// (`at` is sock_ckpt_name_at's answer, or "".)
struct fd *sock_ckpt_rebuild(const struct sock_ckpt_desc *desc, const char *at, int *err);

// Why the last sock_ckpt_rebuild could not put a bound or listening socket
// back as it was (it came back hung up instead), or NULL when it could.
// Cleared at the start of every rebuild.
const char *sock_ckpt_rebuild_failure(void);

const char *sock_ckpt_state_name(uint32_t state);

#endif
