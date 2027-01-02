#ifndef FD_H
#define FD_H
#include <dirent.h>
#include <sys/stat.h>
#include "emu/memory.h"
#include "util/list.h"
#include "util/ro_locks.h"
#include "util/sync.h"
#include "util/bits.h"
#include "util/read_marks.h"
#include "fs/stat.h"
#include "fs/pipe.h"
#include "fs/proc.h"
#include "fs/sockrestart.h"

// The longest name of a unix socket: a path may fill all of a sockaddr_un, and
// has a NUL after it.
#define UNIX_NAME_MAX_ 109

// FIXME almost everything that uses the structs in this file does so without any kind of sane locking

struct fd {
    atomic_uint refcount;
    unsigned flags;
    mode_t_ type; // just the S_IFMT part, it can't change
    const struct fd_ops *ops;
    struct list poll_fds;
    lock_t poll_lock;
    unsigned long offset;
    // fcntl(F_SETOWN)/fcntl(F_GETOWN): the pid (positive) or process group
    // (negative, -pgid) that would receive SIGIO/SIGURG for this fd. 0 means
    // no owner. Stored generically here (not under the socket union) because
    // F_SETOWN/F_GETOWN are valid on any fd type on Linux, not just sockets.
    pid_t_ owner;

    // Which events on this file no inotify watch asks for, and as of which of
    // the changes that could end that, in the upper half (inotify_fd).
    _Atomic uint64_t inotify_quiet;

    // Who opened this description, as much of Linux's f_cred as AOK has
    // anything to compare. One caller asks: linkat(fd, "", ..., AT_EMPTY_PATH)
    // names an inode with no path for it, and Linux allows that only to a
    // caller holding CAP_DAC_READ_SEARCH or still running on the very cred
    // object the open ran on -- so that handing somebody a descriptor does not
    // also hand them the right to give its inode a name they can reach
    // afterwards. Linux compares that object by pointer, which AOK has no
    // equivalent of; a fork gets a fresh one, CLONE_THREAD shares one, and any
    // credential change replaces one. The thread group plus the credential
    // values reproduce all three -- measured on Linux 6.12: a sibling thread
    // is allowed, a forked child is ENOENT, a setresuid that changes nothing
    // stays allowed. An execve is the fourth, and the one that moves no value
    // at all: a process that opens a descriptor and then execs ITSELF keeps
    // its pid, its thread group and every uid, and Linux still answers ENOENT.
    // task->exec_gen is carried here for exactly that case.
    struct {
        bool known; // false for a descriptor created with no task running
        pid_t_ tgid;
        unsigned exec_gen;
        uid_t_ uid, gid, euid, egid, suid, sgid, fsuid, fsgid;
        // What the opener could do, for the files whose writes Linux judges
        // by f_cred (file_ns_capable): its effective capabilities, and the
        // user namespace it held them in -- that namespace's identity
        // (user_namespace.inode, 0 for the initial one) and depth, not a
        // pointer, so nothing is kept alive or compared after it is freed.
        // See fd_ns_capable in kernel/getset.c.
        dword_t cap_effective[2];
        unsigned long user_ns;
        unsigned user_ns_level;
    } open_creds;

    // fd data
    union {
        // tty
        struct {
            struct tty *tty;
            // links together fds pointing to the same tty
            // locked by the tty
            struct list tty_other_fds;
            // tty->hangup_gen as it was when this descriptor was opened.
            // Differing from the tty's current value means a hangup happened
            // after this open, and only then does this fd see EIO.
            unsigned tty_hangup_gen;
        };
        struct {
            struct poll *poll;
        } epollfd;
        // /proc/<pid>/ns/<type>. An index into fs/proc/pid.c's
        // proc_ns_types, read by the nsfs ioctls (NS_GET_NSTYPE and
        // friends). UTS and IPC namespaces are real, so for those two the fd
        // also holds a reference to the one it names (a struct uts_namespace
        // or struct ipc_namespace), which is what setns() installs; every
        // other kind has only its initial namespace, and `ns` is NULL.
        struct {
            unsigned type_index;
            void *ns;
        } nsfs;
        struct {
            uint64_t val;
            bool semaphore; // EFD_SEMAPHORE: read returns 1 and decrements by 1
            unsigned id;    // fdinfo's eventfd-id: one eventfd from another
        } eventfd;
        // fifo (named pipe): links fds open on the same FIFO inode. The shared
        // buffer (struct fifo) lives on the inode; locked by the fifo's fds_lock.
        struct list fifo_other_fds;
        struct {
            struct timer *timer;
            uint64_t expirations;
            // The guest clockid; see struct posix_timer's `clock`.
            uint_t clock;
            // Armed TFD_TIMER_ABSTIME; see struct posix_timer's `abstime`.
            bool abstime;
            uint_t settime_flags; // timerfd_settime's, for fdinfo
        } timerfd;
        // O_PATH|O_NOFOLLOW fd referring to a symlink itself (see
        // generic_openat). Owns one reference on the mount and a malloc'd
        // mount-relative path; fd->mount stays NULL so fd_close doesn't run
        // the filesystem's close on an fd it never opened.
        struct {
            struct mount *mount;
            char *path;
        } opath_link;
        // An O_PATH handle opened through a /proc link on what has no name to
        // reopen by -- a pipe, a socket, an anonymous inode, a directory
        // removed while held (fs/generic.c procfd_open_path). Holds the
        // description; fstat and the /proc link text are the target's.
        struct {
            struct fd *target;
        } opath_held;
        struct {
            // The network namespace the socket was made in (kernel/net_ns.h),
            // NULL for the initial one. Owns a reference, for the life of
            // the socket: set where the socket is made and nowhere else.
            struct net_namespace *net_ns;
            // An inet stream or datagram socket of a private network
            // namespace: its host socket is an AF_UNIX one, through which the
            // namespace's loopback traffic travels (fs/sock/net_emul.c, "Loopback in a
            // private network namespace"). net_emul_id names its binding's
            // host path while it is bound; net_emul_dest_port is a connected
            // datagram socket's destination, in network order, or 0.
            bool net_emul;
            bool net_emul_bound;
            // Its own address was filled in by a connect, and a disconnect takes it out.
            bool net_emul_src_filled;
            uint16_t net_emul_dest_port;
            uint32_t net_emul_id;
            // A raw ICMP socket there (also net_emul): nothing is bound or
            // looked up for it. What it sends to the loopback is answered
            // by the kernel, into net_emul_icmp_fd -- the other end of the
            // host socket pair it reads. net_emul_icmp_filter is its
            // ICMP_FILTER (a set bit is a type not wanted).
            // (IPV6_V6ONLY, as set: an IPv6 socket bound to the wildcard
            // without it takes IPv4's traffic for the port as well.)
            bool net_emul_v6only;
            // A TCP connection on the loopback there or across a veth: its two
            // ends know of one another by this (net_emul_paired), and this one
            // may be reset, by the other or for want of it.
            uint32_t net_emul_pair;
            _Atomic bool net_emul_reset;
            // What shutdown was asked of a stream or local socket: 1 reading, 2
            // writing. A local connection has what was asked at its other end
            // here too: no more reading there is no more writing here.
            _Atomic uint8_t shut;
            bool net_emul_icmp;
            int net_emul_icmp_fd;
            uint32_t net_emul_icmp_filter;
            // The far end's address once connected or accepted (its port is
            // net_emul_dest_port): loopback, or across a veth (fs/net_vif.h).
            // IPv4 in the first four bytes.
            bool net_emul_peer_set;
            bool net_emul_peer_v6;
            uint8_t net_emul_peer_addr[16];
            // A raw ICMP socket's: where each message queued to it came from,
            // in order, for the address a receive reports (fs/sock/net_emul.c).
            struct net_emul_icmp_from *net_emul_icmp_from;
            // A packet socket's (fs/sock/packet.c).
            struct packet_sock *packet;
            // An ICMP socket's: the port connect() named, which is nothing to
            // it but what getpeername says; and a ping socket's id where the
            // host's sockets have none (fs/sock/ping.c). In network order.
            uint16_t icmp_peer_port;
            _Atomic uint16_t ping_id;
            // A TCP socket's connection through a tun (fs/net_stack.c).
            struct net_stack_tie *_Atomic net_tie;
            // What the machine's own socket is to a tun beside the host's
            // interfaces (fs/sock/net_main.c).
            struct net_main_sock *_Atomic net_main;
            _Atomic uint32_t net_hears;     // its number in fs/net_fwd.c, or 0
            int domain;
            int type;
            int protocol;

            // These are only used as strong references, to keep the inode
            // alive while there is a listener.
            struct inode_data *unix_name_inode;
            struct unix_abstract *unix_name_abstract;
            // What its maker was under, for a caller that may reach only the
            // abstract sockets of its own sandbox (kernel/landlock.h).
            struct landlock_domain *landlock;
            // And where that is from the machine's root, however it was named (relative,
            // by /proc/self/fd, in a mount namespace): a checkpoint binds it there again.
            char *unix_name_at;
            uint8_t unix_name_len;
            char unix_name[UNIX_NAME_MAX_];
            struct fd *unix_peer; // locked by peer_lock, for simplicity
            // Connected, and the name of the other end, for getpeername while
            // unix_peer is not there to ask: before the listener has accepted,
            // after the other end has closed, and for a datagram socket.
            // Locked by peer_lock.
            bool unix_peer_known;
            uint8_t unix_peer_name_len;
            char unix_peer_name[UNIX_NAME_MAX_];
            cond_t unix_got_peer;
            bool unix_peer_pending;
            size_t unix_peer_off;
            char unix_peer_buf[sizeof(struct fd *)];
            // Queue of struct scm for sending file descriptors
            // locked by fd->lock
            struct list unix_scm;
            // Cookie this socket's connect() put on the wire, while it is
            // still unconsumed. Non-zero means "connected, but no accept has
            // linked unix_peer yet", which is when SCM_RIGHTS parcels have to
            // wait with the cookie rather than on a peer that does not exist.
            // Locked by unix_token_lock.
            uint64_t unix_peer_cookie;
            struct ucred_ {
                // What the guest is told (UCRED_SIZE bytes of it)...
                pid_t_ pid;
                uid_t_ uid;
                uid_t_ gid;
                // ...and when it was so, in ticks since boot, 0 if that is
                // not known: a process that began later only has the number
                // (ucred_process).
                uint32_t seen;
            } unix_cred;
            struct ucred_ unix_peer_cred;
            bool unix_peer_cred_valid;
            // The supplementary groups that go with each (SO_PEERGROUPS), NULL
            // when not known. Each owns a reference; locked by peer_lock.
            struct unix_groups *unix_groups, *unix_peer_groups;
            bool unix_passcred;
            bool unix_devlog_sink;
            bool unix_initctl_sink;
            bool reuseaddr;
            bool reuseport;
            // euid at bind() time. SO_REUSEPORT lets several sockets share a
            // port, and Linux requires every member of the group to have the
            // same effective uid -- otherwise any user could join a root
            // daemon's port and take its connections. Only meaningful once
            // the socket is bound.
            uid_t_ bind_euid;
            // bind() gave this inet socket its address on the host: it holds
            // the port from then on, listening or not (an accepted
            // connection, which shares its listener's port, never does).
            bool inet_bound;
            bool inet_bound_any;    // and that bind was to any address
            bool host_reuse_ours;   // the host's SO_REUSEADDR is not the guest's (sock_ckpt_renew_tcp)
            // UDP over IPv6: it has a port, so a send need not see to that
            // (udp_host_autobind, fs/sock/udp.c).
            bool udp_has_port;
            bool listening; // listen() called: SO_ACCEPTCONN (Darwin can't report it)
            // SO_ERROR is read-and-clear at the host level: the first getsockopt()
            // to observe a nonzero value resets it to 0 for every later reader.
            // iSH's own internal readiness probes (see socket_tcp_connect_write_ready
            // in fs/sock/wait.c, called from every poll/epoll scan of a connecting socket)
            // query it purely as a boolean and would otherwise silently steal the
            // one authoritative read a guest's own getsockopt(SOL_SOCKET, SO_ERROR)
            // needs after a nonblocking connect() -- observed making a refused
            // loopback connect() report success. Stashed here the first time an
            // internal probe observes it nonzero; consumed (and cleared) by the
            // guest-facing getsockopt(SO_ERROR) handler in preference to a
            // since-reset host value of 0.
            int host_connect_error;
            // The host has been asked to connect a TCP socket, and has not
            // refused at once: see sock_darwin_tcp_state (fs/sock/file.c).
            _Atomic bool host_connecting;
            // Set once the ENOTCONN->ECONNRESET translation in fs/sock/file.c has
            // fired: iOS killed this connected socket when the device slept and
            // it is never coming back. Without it the translation re-delivered
            // the same error on every call while poll went on reporting the fd
            // readable -- chronyd at 106% of one core, 47496 failing recvmmsg
            // in 12 seconds. A dead connection reports itself once.
            bool conn_dead;
            // An AF_UNIX datagram socket the guest connected (socketpair or
            // connect), which Linux keeps pointed at its peer even after the
            // peer closes: its next send without an address fails
            // ECONNREFUSED, and only that send disconnects it (ENOTCONN from
            // then on). Darwin disconnects it at the peer's close, so this is
            // the only record left that it was connected. Set by
            // socketpair/connect, cleared by the first send that reports it.
            bool dgram_peer_set;
            // And which one, when it was by a name: the number of that socket's entry
            // among the bound ones (struct unix_listener_cred), else 0. Under that
            // list's lock, as is the next.
            uint32_t dgram_peer_id;
            bool dgram_choosy;  // bound, and connected: counted in unix_dgrams_choosy
            // This socket was rebuilt by a checkpoint restore and has no peer
            // and no address -- the host object it stands for died with the
            // process that owned it. The descriptor underneath is a
            // socketpair whose other end is already closed, so reads, writes
            // and poll all behave the way a vanished peer behaves; this flag
            // is what stops getsockname/getpeername from reporting THAT
            // socket's AF_UNIX identity instead of the one the guest knows it
            // by. See fs/sock_ckpt.h.
            bool ckpt_hungup;
            // The options of fs/sock/opttab.c's table that were set, and
            // what of them a receive has to act on (enum sock_wants).
            struct sockopt_kept *kept;
            uint16_t kept_count;
            // The multicast groups it is in (fs/sock/mcast.c).
            uint16_t mcast_count;
            struct sock_mcast *mcast;
            int mcast_if;       // IP_MULTICAST_IF, a link of our own, or 0
            uint32_t wants;
            // Held back by UDP_CORK or MSG_MORE (fs/sock/udp.c).
            struct udp_cork *udp_cork;
            struct dgram_filter *_Atomic dgram_filter;  // SO_ATTACH_FILTER's, there too
            bool ip_recverr;
            bool ipv6_recverr;
            struct sock_errq *_Atomic errq;     // what it was told (fs/sock/errqueue.c)
            bool icmp6_filter_valid;
            uint32_t icmp6_filter[8];
            dword_t tcp_defer_accept;
            char tcp_congestion[16];
            // Linux accepts these unconditionally and BSD has no equivalent
            // knob. Returning ENOPROTOOPT is a state real Linux never produces
            // -- a program tuning a connection sees an error where every Linux
            // gives success -- so the value is kept and reported back, the same
            // way tcp_defer_accept above already is. They are advisory
            // (retry/timeout/window hints), so a host stack that does not act
            // on them degrades gracefully; TCP_USER_TIMEOUT is the one with
            // real teeth, and a connection simply keeps Darwin's own timeout.
            dword_t tcp_syncnt;
            dword_t tcp_linger2;
            dword_t tcp_window_clamp;
            dword_t tcp_user_timeout;
            dword_t tcp_quickack;
            dword_t tcp_maxseg;
            dword_t tcp_fastopen;
            bool tcp_quickack_set;

            // SOL_SOCKET options Darwin has no knob for, kept so the get
            // reports what the set was given (see fs/sock.h).
            dword_t so_priority;
            dword_t so_mark;
            dword_t so_busy_poll;
            dword_t so_busy_poll_budget;
            bool so_prefer_busy_poll;
            bool so_no_check;
            // SO_INCOMING_CPU reports which CPU last received on this
            // socket. Linux answers -1 until one has, and AOK never steers by
            // CPU, so -1 is the honest and permanent answer -- a state real
            // Linux produces for every socket that has not received yet. A
            // value the guest sets is kept and reported back, as Linux does
            // (there it is a hint for SO_REUSEPORT group selection, which a
            // stack is free to ignore).
            dword_t so_incoming_cpu;
            // SO_PEEK_OFF: how far into the queue the next MSG_PEEK of a stream
            // starts, or negative for none (sock_peek_past).
            dword_t so_peek_off;
            // IP_RETOPTS: whether to attach received IP options to messages.
            // Darwin cannot deliver them, but the flag itself round-trips --
            // ping reads it back after setting it.
            bool ip_retopts;
            // SO_RCVBUF/SO_SNDBUF as LINUX reports them, once the guest has
            // set one. Linux stores twice what you ask for (the second half
            // is its own bookkeeping overhead) with a floor and a cap, and
            // getsockopt returns that doubled number -- so a program that
            // sets 8192 and reads back 8192 concludes its request was
            // silently truncated. Untouched until a set arrives, so the
            // default keeps coming from the host and stays whatever the host
            // stack chose.
            dword_t so_rcvbuf;
            dword_t so_sndbuf;
            bool so_rcvbuf_set;
            bool so_sndbuf_set;
            // SO_BINDTODEVICE: the interface name this socket was bound to,
            // empty when it never was. Reported back by getsockopt, which is
            // what a caller checks after setting it.
            char so_bindtodevice[16];

            // AF_UNIX SOCK_SEQPACKET carried as framed messages on a host
            // stream, because the host has no SEQPACKET (fs/sock/sock_internal.h, struct
            // unix_seqpacket_hdr). The send lock keeps one frame's write whole
            // against another sender's, and the receive lock one frame's
            // read against another reader's; seqpacket_lowat is the
            // SO_SNDLOWAT last set on the host, so an unchanged frame size
            // costs no syscall; seqpacket_host_buf is the host send buffer,
            // which bounds the largest frame that can go out whole.
            bool seqpacket_framed;
            lock_t seqpacket_send_lock;
            lock_t seqpacket_recv_lock;
            int seqpacket_lowat;
            int seqpacket_host_buf;

            // A TCP bind() that has NOT been handed to the host yet. Linux
            // refuses connections to a bound-but-not-listening socket (RST);
            // Darwin silently drops the SYN, so the client hangs for ~8s
            // instead of getting ECONNREFUSED. Holding the port is what causes
            // that, so it is not held until listen() or connect() needs it.
            // The address is kept here so getsockname can still answer.
            bool bind_deferred;
            // Raw bytes rather than struct sockaddr_max_: fs/fd.h does not
            // include fs/sock.h, and this only ever travels back to bind().
            char deferred_addr[128];
            uint_t deferred_addr_len;

            // Guest-loopback NAT (fs/sock/nat.c inet_nat_*): when a guest
            // bind() asks for a loopback endpoint the host can't provide
            // (a 127.x.y.z alias macOS doesn't have, or a privileged
            // port), the host socket is silently re-bound to
            // 127.0.0.1:<ephemeral> and these carry the guest-visible
            // address so getsockname/getpeername and datagram source
            // addresses keep telling the guest what it expects.
            // All stored in network byte order.
            bool inet_nat_bound;
            uint32_t inet_nat_bound_addr;
            uint16_t inet_nat_bound_port;
            bool inet_nat_peer;
            uint32_t inet_nat_peer_addr;
            uint16_t inet_nat_peer_port;
            // A UDP connect() to port 0, which Linux allows and Darwin refuses
            // (EADDRNOTAVAIL): the host socket is connected to a stand-in port
            // instead, for the route and the source address -- glibc's
            // getaddrinfo ranks addresses by exactly that probe -- and this
            // says the guest's peer is port 0: no getpeername, and sends go
            // nowhere. See sys_connect_common.
            bool inet_port0_peer;

            uint32_t netlink_port_id;
            uint32_t netlink_groups;
            char *netlink_reply;
            size_t netlink_reply_len;
            size_t netlink_reply_off;
            // Datagram boundaries inside netlink_reply: each entry is the END
            // offset of one datagram, and bytes past the last entry are a
            // datagram still being built. A netlink socket is a datagram
            // socket, so one recvmsg returns ONE of these -- see
            // netlink_reply_seal_locked in fs/sock/netlink.c for why a dump's
            // NLMSG_DONE has to arrive in a datagram of its own.
            size_t *netlink_reply_bounds;
            size_t netlink_reply_nbounds;
            size_t netlink_reply_bounds_cap;
            // Guards the three netlink_reply* fields above (and the
            // notification-append path below) against a background
            // notifier thread racing the guest thread's own sendmsg/
            // recvmsg/poll on this fd -- see netlink_notify_link_change in
            // fs/sock/rtnetlink.c. Nothing else in this file touched these fields
            // from more than one thread before that feature existed, so
            // there was previously no lock here at all.
            lock_t netlink_reply_lock;
            // A blocking receive with nothing queued waits here, under
            // netlink_reply_lock; netlink_append_nlmsg notifies it.
            cond_t netlink_reply_cond;
            // SO_RCVTIMEO/SO_SNDTIMEO: no host fd to hold them. `set` with a
            // zero value is Linux's zero-jiffy timeout, what a NEGATIVE
            // timeval gives: never wait. Unset is no timeout at all. Only the
            // receive side is ever consulted -- a netlink send never waits --
            // but both read back as set.
            struct timespec netlink_rcvtimeo;
            struct timespec netlink_sndtimeo;
            bool netlink_rcvtimeo_set;
            bool netlink_sndtimeo_set;
            // Membership in the process-wide list of netlink sockets
            // subscribed to at least one multicast group (netlink_groups
            // != 0), maintained in fs/sock/rtnetlink.c. Only valid while
            // netlink_notify_registered is true.
            struct list netlink_notify_link;
            bool netlink_notify_registered;
            // Set by TASKSTATS_CMD_ATTR_REGISTER_CPUMASK. Rides the same
            // registry as the notify subscribers above -- registration and
            // lifetime are already correct there, and a second list would be a
            // second chance to leak a dead fd.
            bool netlink_taskstats_listener;
            bool netlink_cap_ack;
            bool netlink_ext_ack;
            // The receive queue was full and something meant for it was
            // dropped: the next receive says ENOBUFS, once (Linux's sk_err
            // from netlink_overrun), and nothing more is queued until the
            // reader has emptied it (NETLINK_S_CONGESTED). NETLINK_NO_ENOBUFS
            // asks for neither. Under netlink_reply_lock.
            bool netlink_overrun;
            bool netlink_congested;
            bool netlink_no_enobufs;
            bool netlink_get_strict_chk;
            // SO_RCVBUF/SO_SNDBUF on a fake (real_fd < 0) netlink socket: no
            // real fd to ask the host kernel, so track what setsockopt was
            // given (Linux-kernel-style doubled) and hand it back verbatim on
            // getsockopt. See sock_init_emulation_defaults for the default.
            dword_t netlink_rcvbuf;
            dword_t netlink_sndbuf;
        } socket;

        // See app/Pasteboard.m
        struct {
            // UIPasteboard.changeCount
            uint64_t generation;
            // Buffer for written data
            void* buffer;
            // its capacity
            size_t buffer_cap;
            // length of actual data stored in the buffer
            size_t buffer_len;
        } clipboard;

        // can fit anything in here
        void *data;
    };
    // fs data
    union {
        struct {
            struct proc_entry entry;
            unsigned dir_index;
            // Held to render, and to copy out of what was rendered: two threads
            // reading one fd each rendered into the one buffer, and either could
            // move it (realloc) while the other was copying out of it. Linux's
            // seq_file has a lock for this too.
            lock_t data_lock;
            struct proc_data data;
            // Open /proc/.../mountinfo fds, linked into the global
            // mountinfo-watch list (fs/proc.c) so mount-table changes can
            // poll_wakeup them (libmount's kernel mount monitor -- systemd --
            // registers mountinfo in epoll with EPOLLIN|EPOLLET and relies on
            // a new edge per mount change). Null links for other proc fds.
            struct list mountinfo_link;
            // The rendering in `data` belongs to ONE read pass, exactly as
            // Linux's single_open seq_file buffer does (fs/proc.c,
            // proc_data_for_read). data_valid says the buffer holds a
            // rendering at all; data_pos is the file offset the next read has
            // to start at to be served from it, i.e. one past the last byte
            // handed out. Zeroed by fd_create, so a fresh fd renders on its
            // first read.
            bool data_valid;
            off_t data_pos;
        } proc;
        struct {
            int num;
            // What its terminal's node was when it was opened: a handle on it
            // outlives the terminal, whose number may be another's by then.
            const struct tty *tty; // compared, never followed
            mode_t_ perms;
            uid_t_ uid, gid;
        } devpts;
        struct {
            struct tmp_dirent *dirent;
            struct tmp_dirent *dir_pos;
            // readdir phase: 0 = emit ".", 1 = emit "..", 2 = children (dir_pos)
            unsigned dots_pos;
            // An interface file of a cgroup2 mount (fs/tmp/cgroup2.inc): what
            // the last read from the start was given, which event count that
            // was at, for poll, and the list every open one is on.
            bool text_read;
            char *text;
            size_t text_len;
            _Atomic unsigned event_seen;
            struct list cgroup_link;
            // The cgroup namespace it was opened in, a reference: that is whose
            // rules a write is held to, whoever writes.
            struct cgroup_namespace *cgroup_ns;
        } tmpfs;
        struct {
            // The node, packed by fs/proc/root.c's sysfs_encode_node.
            void *node;
            // Read since it was opened. An attribute says "may have changed"
            // (POLLPRI|POLLERR) until then and not after, the way kernfs
            // compares the file's event count with the one its last read saw.
            bool read;
        } sysfs;
        void *fs_data;
    };

    // fs/inode data
    struct mount *mount;
    // The mount flags in force when this fd was opened. Not mount->flags: for
    // a bind, `mount` is the ORIGIN it aliases and carries the origin's flags,
    // while ro/nosuid/nodev/noexec belong to the bind. See
    // find_mount_and_trim_path_flags.
    int mount_flags;
    int real_fd; // seeks on this fd require the lock TODO think about making a special lock just for that
    bool realfs_fifo_had_data;
    // What tee(2) has looked at in this host pipe (fs/pipe.h). A named FIFO,
    // which several descriptions may read, has one in its struct host_fifo.
    struct pipe_ahead pipe_ahead;
    // Whether the setuid/setgid strip on first write has already been done for
    // this descriptor. See file_remove_privs in kernel/fs.c.
    bool privs_checked;
    // Which of the HOST's own standard streams this descriptor is, as the
    // entry point handed it over (create_piped_stdio): 1 + the stream, so 1,
    // 2 or 3, and 0 for every other descriptor. real_fd cannot say it: a
    // checkpoint restore wraps a COPY of the host's stream, above 2, and the
    // classifier that asked real_fd refused the resumed session's next save
    // on its own stdin. See ckpt_classify_fd in kernel/checkpoint.c. Here, in
    // the padding before `dir`, so no other field moves and the struct keeps
    // its size.
    uint8_t host_stdio;
    // realfs, what shares its reads, and sockets: the host's descriptor has
    // O_NONBLOCK, given it so that no guest task sleeps in a host read or
    // recvmsg where nothing can reach it, and keeps it (realfs_force_nonblock).
    // The guest's own O_NONBLOCK is in `flags`, and is what F_GETFL says. In
    // that same padding.
    _Atomic bool host_nonblock;
    DIR *dir;
    struct inode_data *inode;
    ino_t fake_inode;
    struct statbuf stat; // for adhoc fs
    struct fd_sockrestart sockrestart; // argh

    // these are used for a variety of things related to the fd
    lock_t lock;
    cond_t cond;

    // Linux's f_pos_lock: held across a call that reads the position and moves
    // it on (fd_pos_lock). Two threads sharing the fd interleaved those, so a
    // directory's entries came back twice and others were skipped entirely, and
    // so did a file's bytes.
    //
    // Separate from `lock` above because tmpfs_readdir takes that one itself
    // to guard its own dir_pos, and this has to wrap the readdir call.
    lock_t pos_lock;

    // The mount this fd was opened through, as mountinfo, statx and fdinfo
    // name it, and whether it was opened at that mount's root. Not `mount`'s:
    // for a bind, `mount` is the ORIGIN the bind aliases, while the bind is a
    // mount of its own with its own ID. 0 for a descriptor not opened by path,
    // which reports mount_id(mount). See find_mount_and_trim_path_seen.
    // At the end, so app code built against an older fd.h keeps its offsets.
    int mnt_id;
    bool mnt_root;

    // The bind mount this descriptor was opened through, or NULL. A
    // reference, dropped by fd_close: `mount` is the bind's ORIGIN and holds
    // only that, so without this nothing held the bind itself, and umount of
    // a bind with files open and cwds in it succeeded where Linux says EBUSY.
    // It also keeps a lazily unmounted bind (mount_remove_lazy) alive for as
    // long as it is used, which is what lets generic_getpath_shown name paths
    // from its root the way Linux does. Set by generic_openat_norm, for the
    // O_PATH pseudo-descriptors too. At the end, for the same reason as
    // mnt_id.
    struct mount *bind_mount;
    // The one of the two that counts this among its `writers`, or NULL.
    struct mount *written_mount;

    // realfs/fakefs: this description's file position is `offset`, not the
    // host descriptor's, and its access mode and status flags are `flags`,
    // not the host's. Set on a description realfs_reopen made of a file no
    // path reaches: Darwin cannot open an unlinked file afresh, so its host
    // descriptor is a dup of the one it was made from, sharing that one's
    // position and flags, and every read, write and seek goes by position
    // instead. At the end, for the same reason as mnt_id.
    bool realfs_own_offset;
    // realfs/fakefs: a host named FIFO's reader/writer accounting, which
    // Darwin does not report (fs/host_fifo.c). NULL for anything else. At the
    // end, for the same reason as mnt_id.
    struct host_fifo *host_fifo;
    // A FIFO read end: its FIFO's writer count (Linux's w_counter) at this
    // open. Hung up only once that has moved. fs/host_fifo.c and fs/fifo.c.
    unsigned fifo_version;
    int host_fifo_accmode;        // O_ACCMODE_ bits this description counts as
    struct list host_fifo_fds;    // on host_fifo->fds
    // fakefs: the mount-relative path this description was opened by (owned,
    // freed by fakefs_close), or NULL. A file with several hard links has one
    // inode and so no one path the metadata can name; Linux names the one it
    // was opened by -- /proc/<pid>/exe above all, which uutils' multicall
    // coreutils checks against argv[0] (Ubuntu 25.10's coreutils are 115 hard
    // links of one binary, and every one refused to run). fakefs_getpath uses
    // it while it still names the same inode. At the end, for the same reason
    // as mnt_id.
    char *fake_open_path;
    // The buffer of a pipe, or of a FIFO on a fakefs (fs/fifo.h), of which this
    // holds a reference. At the end, as mnt_id.
    struct fifo_file *fifo;
    // An open file of an overlay (fs/overlay.c). At the end, as mnt_id.
    struct ovl_file *ovl;
    // A layer's file, held by such an open file: no one's descriptor, so its
    // close is no event.
    bool internal;
    // The mount tree fsmount() or open_tree(OPEN_TREE_CLONE) made for this
    // descriptor, by the ID of its top, or 0. Closing it takes the tree apart if
    // nothing has placed it (mount_tree_dissolve). At the end, as mnt_id.
    int owned_mount;
    // What leads into this directory while something is mounted over it, a reference,
    // and how many changes there had been to the mounts when that was last asked
    // (mount_dir_covered). At the end, as mnt_id.
    struct mount *aside;
    bool aside_used;
    unsigned aside_asked;
    // The description was opened under Landlock rules that do not let it be
    // truncated, or be asked a device's ioctls (kernel/landlock.c). It keeps
    // that whoever holds it.
    bool landlock_no_truncate;
    bool landlock_no_ioctl;
    // Signal-driven I/O (fs/fasync.c); `owner`, above, is who is signalled.
    struct {
        bool on;            // O_ASYNC
        bool owner_tid;     // one thread, not its process (F_OWNER_TID)
        atomic_bool quiet;  // its watch is being set up
        unsigned char watched;
        int sig;            // F_SETSIG's, or 0
        int fd;             // the descriptor O_ASYNC was asked through
        uid_t_ owner_uid, owner_euid; // whoever set the owner
    } async;
    // This open made the file (F_CREATED_QUERY).
    bool created;
    // F_SET_RW_HINT's, for a file with no inode_data to keep it.
    qword_t write_hint;
    // Of a TCP socket: the urgent byte, taken off the host by a look at it and
    // not yet by the program (sock_urgent). At the end, as all new ones are.
    // urgent_left: how much of the stream comes before it.
    bool urgent_held;
    char urgent_byte;
    size_t urgent_left;
    // What this has done to its inode's `writers`: counted as one, or, held by a
    // program that runs from it, keeps there from being any.
    bool writes_inode;
    atomic_bool runs_inode;
    // And to its `readers`; and whether it holds a lease (fs/lease.c).
    bool reads_inode;
    bool leased;
    // An open /dev/kmsg (fs/mem.c). Not in the union with what a filesystem
    // keeps: a device's node is on one, which fstat and close go on asking, and
    // with a node on a tmpfs (what a container has for its /dev) they found
    // this in place of the file and crashed. At the end, as mnt_id.
    struct {
        // Linked into the global kernel-log watch list so a newly logged line
        // can poll_wakeup it -- `dmesg --follow` and systemd-journald both
        // epoll this rather than sitting in a blocking read.
        struct list link;
        // The sequence number of the record at fd->offset. Every record
        // /dev/kmsg emits carries one, and the reader just counts up: it
        // is recovered from the byte position only at open and lseek,
        // where the position can jump (kernel/log.c, ish_log_line_seek).
        uint64_t seq;
    } kmsg;
};
// Of a file about to be run: nobody is to write to it for as long as this is open.
// ETXTBSY if somebody can already.
int fd_deny_write(struct fd *fd);
// Who is told of the file's events: a process, a thread of one, or a process
// group (negative), by the machine's own number.
void fd_setown_global(struct fd *fd, pid_t_ who, bool tid);
int fd_setown(struct fd *fd, pid_t_ who, bool tid);
pid_t_ fd_getown(struct fd *fd);

// Whether a positioned write (an fd_ops pwrite) goes to end of file. Linux
// appends on an O_APPEND description whatever offset it was given (man 2
// pwrite, BUGS); pwritev2's RWF_APPEND and RWF_NOAPPEND override that for one
// call, which is the calling thread's (fd_pwrite_append_now, set around the op).
// musl 1.2.6 sends every pwrite() as pwritev2(..., RWF_NOAPPEND) to get POSIX's
// write-at-the-offset.
enum fd_pwrite_append { FD_PWRITE_APPEND_DEFAULT, FD_PWRITE_APPEND_FORCE,
    FD_PWRITE_APPEND_NEVER };
extern __thread enum fd_pwrite_append fd_pwrite_append_now;
bool fd_pwrite_appends(const struct fd *fd);

typedef sdword_t fd_t;
#define AT_FDCWD_ -100

struct fd *fd_create(const struct fd_ops *ops);
// Is the caller still running on the credentials this descriptor was opened
// with? See open_creds above; linkat(AT_EMPTY_PATH) is the only caller.
bool fd_open_creds_match(struct fd *fd);
struct fd *fd_retain(struct fd *fd);
// Like fd_retain, but for promoting a non-owning pointer found via a
// secondary lookup structure (e.g. a global registry keyed off fd->data)
// whose own lock does NOT participate in fd_close's refcount-reaches-zero
// decision. Plain fd_retain would happily resurrect an fd whose refcount
// has already hit 0 in a concurrent fd_close, racing its ops->close/free.
// Returns NULL (no reference taken) if the fd is already past that point.
struct fd *fd_retain_if_live(struct fd *fd);
int fd_close(struct fd *fd);

int fd_getflags(struct fd *fd);
// What F_SETFL may change.
// (O_ASYNC is no fd->flags bit: fd->async.on.)
#define FD_ALLOWED_FLAGS (O_APPEND_ | O_NONBLOCK_)
int fd_setflags(struct fd *fd, int flags);
// Around a change to flags already there; unlock() what it returns. Held for no
// more than that, and nothing else is taken inside it but what fasync_set takes.
lock_t *fd_flags_lock(struct fd *fd);
// FIONBIO.
int fd_set_nonblock(struct fd *fd, bool on);
// Around a call that uses the description's position and moves it (Linux's
// fdget_pos). Says whether it took the lock, which fd_pos_unlock is to be told.
// Before `lock`, where both are held.
bool fd_pos_lock(struct fd *fd);
void fd_pos_unlock(struct fd *fd, bool locked);

#define NAME_MAX 255
// name is sized for what a host directory can hold, not for the guest's
// NAME_MAX. APFS limits a name to 255 UTF-16 units, so a non-ASCII name runs
// to 765 bytes of UTF-8, and exFAT volumes are the same. Linux lists names
// like that: fs/readdir.c refuses only a name of PATH_MAX bytes or more, and
// FUSE allows 1024. 1024 is the size of Darwin's d_name, so realfs_readdir
// can pass every Darwin host name through whole.
#define DIR_ENTRY_NAME_SIZE 1024
struct dir_entry {
    qword_t inode;
    byte_t type;
    char name[DIR_ENTRY_NAME_SIZE];
};

static inline byte_t dir_entry_type_for_mode(mode_t_ mode) {
    switch (mode & S_IFMT) {
        case S_IFREG: return DT_REG;
        case S_IFDIR: return DT_DIR;
        case S_IFLNK: return DT_LNK;
        case S_IFCHR: return DT_CHR;
        case S_IFBLK: return DT_BLK;
        case S_IFIFO: return DT_FIFO;
        case S_IFSOCK: return DT_SOCK;
        default: return DT_UNKNOWN;
    }
}

#define LSEEK_SET 0
#define LSEEK_CUR 1
#define LSEEK_END 2
// SEEK_DATA/SEEK_HOLE. A filesystem is always allowed to report that a file
// has no holes -- that is what a fully-allocated file looks like, and it is
// the answer the generic path gives: DATA is wherever you already are, and
// the only HOLE is the implicit one at EOF. Returning EINVAL instead told
// callers the file was not seekable that way at all, and tools that use them
// to copy sparsely (cp --sparse, tar, rsync, systemd-journald's compaction)
// fall back to a whole-file scan or fail outright.
#define LSEEK_DATA 3
#define LSEEK_HOLE 4

struct fd_ops {
    // required for files
    // TODO make optional for non-files
    ssize_t (*read)(struct fd *fd, void *buf, size_t bufsize);
    ssize_t (*write)(struct fd *fd, const void *buf, size_t bufsize);
    ssize_t (*pread)(struct fd *fd, void *buf, size_t bufsize, off_t off);
    ssize_t (*pwrite)(struct fd *fd, const void *buf, size_t bufsize, off_t off);
    off_t_ (*lseek)(struct fd *fd, off_t_ off, int whence);

    // Reads a directory entry from the stream
    // required for directories
    int (*readdir)(struct fd *fd, struct dir_entry *entry);
    // Called before a sequence of readdir calls
    void (*readdir_begin)(struct fd *fd);
    // Called after a sequence of readdir calls
    void (*readdir_end)(struct fd *fd);
    // Return an opaque value representing the current point in the directory stream
    // optional, fd->offset will be used instead
    unsigned long (*telldir)(struct fd *fd);
    // Seek to the location represented by a pointer returned from telldir
    // optional, fd->offset will be used instead
    void (*seekdir)(struct fd *fd, unsigned long ptr);

    // map the file
    int (*mmap)(struct fd *fd, struct mem *mem, page_t start, pages_t pages, off_t offset, int prot, int flags);
    // Fetch whatever ->mmap will need for [offset, offset+len) BEFORE the
    // address space is locked, and report any error that fetch produces.
    //
    // ->mmap itself runs under the address-space WRITE lock with the
    // process's other threads quiesced, so a filesystem whose bytes live
    // outside the kernel cannot go and get them there: it would freeze every
    // sibling thread for the duration, and deadlock outright when the thread
    // it is waiting on is one of them -- which is exactly the shape of a
    // program that mounts a FUSE filesystem and then maps a file on it.
    // Linux has no such problem because it faults pages in lazily; AOK maps
    // eagerly, so the fetch is hoisted out to here instead.
    //
    // Optional. NULL means ->mmap needs no preparation.
    int (*mmap_prepare)(struct fd *fd, off_t offset, size_t len);

    // returns a bitmask of operations that won't block
    int (*poll)(struct fd *fd);

    // returns the size needed for the output of ioctl, 0 if the arg is not a
    // pointer, -1 for invalid command
    ssize_t (*ioctl_size)(int cmd);
    // if ioctl_size returns non-zero, arg must point to ioctl_size valid bytes
    int (*ioctl)(struct fd *fd, int cmd, void *arg);

    int (*fsync)(struct fd *fd);
    int (*close)(struct fd *fd);

    // handle F_GETFL, i.e. return open flags for this fd
    int (*getflags)(struct fd *fd);
    // handle F_SETFL, i.e. set O_NONBLOCK
    int (*setflags)(struct fd *fd, dword_t arg);

    // For adhoc fds shown in /proc/<pid>/fd as "anon_inode:<class>", the
    // class spelled as Linux spells it ("[eventfd]", "[timerfd]", "inotify");
    // one beginning with '/' is shown whole ("/dmabuf:"). NULL when the type is
    // taken from stat.mode instead (sockets -> socket:, pipes -> pipe:).
    const char *anon_inode_class;

    // What /proc/<pid>/fdinfo/<n> says of this kind of file, after the lines
    // every file has. Called with a reference and no lock. NULL: nothing.
    void (*show_fdinfo)(struct fd *fd, struct proc_data *buf);

    // Linux has no poll operation for this file, so epoll_ctl refuses it with
    // EPERM, though poll and select answer DEFAULT_POLLMASK (.poll =
    // poll_default_mask). For what kernel/epoll.c's coarse rule -- directories
    // and regular files on ordinary filesystems -- does not catch: a
    // /proc/<pid>/ns file, an fsopen context.
    bool epoll_refuses;
    // Its poll on Linux reports EPOLLIN and EPOLLOUT alone, without the
    // EPOLLRDNORM and EPOLLWRNORM nearly every file reports beside them.
    bool poll_plain;

    // Which family this is, for anything that has to reason about descriptors
    // by KIND rather than by behaviour. Set by every fd_ops in the tree.
    //
    // Added for the checkpoint inventory (/proc/ish/checkpoint), which has to
    // answer "what is actually open in a real session, and could it be brought
    // back" -- and the honest answer differs per family, from "re-open the path
    // and seek" to "cannot be restored, only rebuilt". Most fd_ops are static
    // to their own file, so a reader outside cannot compare pointers to
    // identify one; guessing from stat.mode conflates families that share a
    // mode. A name is the smallest thing that makes the question answerable.
    const char *name;

    // ->read and ->write make their own SA_RESTART decision: _ERESTART for an
    // interruption a handler may restart, _EINTR only for one it may not. The
    // read/write dispatchers (kernel/fs.c) then leave an _EINTR alone instead
    // of deciding again, which is all that makes a never-restarted wait
    // expressible through them.
    //
    // Set by sockets, where the answer depends on the wait: signal(7) never
    // restarts one with SO_RCVTIMEO/SO_SNDTIMEO armed, and only the op knows
    // whether the wait that was interrupted had a timeout.
    bool decides_restart;

    // A new description of the regular file `fd` holds, for a file no path
    // reaches -- a memfd, an unlinked file -- where Linux opens the inode
    // afresh and AOK has no name to open it by. Only the filesystem's own
    // state is set up here, from `fd`'s; the rest is generic_reopen_pathless's
    // (fs/generic.c), which calls this. `flags` is the open's: the access mode
    // is all an implementation needs to look at, to refuse one it cannot give
    // (EACCES). Optional; NULL means such a file has no second description.
    struct fd *(*reopen)(struct fd *fd, int flags);
};

struct fdtable {
    // What every open and close writes, on cache lines of its own: threads that
    // open and close at once get a tenth more done.
    _Alignas(128) lock_t lock;
    unsigned lowest;    // no slot below this one is free
    fd_t newest;        // the last one f_install gave, which may be closed
    // Threads look descriptors up in `files` with no lock (f_get), so what is
    // taken out of it, or the array itself when it grows, is let go of only
    // after read_marks_wait(&readers); so is `cloexec`, which F_GETFD looks at.
    // Everything else is done with `lock`, and briefly: see lock_brief.
    _Alignas(128) atomic_uint refcount;
    unsigned size;
    struct fd **files;
    bits_t *cloexec;
    struct read_marks readers;
};

// A descriptor is leaving a table: drop the caller's mq_notify registration
// if `fd` is a message queue. kernel/mqueue.c.
void mq_fd_flush(struct fd *fd);
// Re-record fd->open_creds from `current`. See fs/fd.c.
void fd_open_creds_stamp(struct fd *fd);

struct fdtable *fdtable_new(int size);
struct fdtable *fdtable_retain(struct fdtable *table);
void fdtable_release(struct fdtable *table);
struct fdtable *fdtable_copy(struct fdtable *table);
int fdtable_unshare_current(void);
void fdtable_free(struct fdtable *table);
void fdtable_do_cloexec(struct fdtable *table);
struct fd *fdtable_get(struct fdtable *table, fd_t f);

// The file at `f`, kept until the call being made ends, whatever another
// thread closes meanwhile. To keep it longer, f_get_retain.
struct fd *f_get(fd_t f);
// Around a system call: what f_get found in between is let go of at the end.
unsigned fd_hold_begin(void);
void fd_hold_end(unsigned mark);
// Hold `fd` till then. False outside a call: the caller takes its own reference.
bool fd_hold_in_call(struct fd *fd);
// The same for the working and root directories, with fs->lock held.
struct fs_info;
void fs_hold_fds(struct fs_info *fs);
// f_get, but NULL for an O_PATH descriptor -- I/O on one is EBADF on Linux.
// See the definition in kernel/fs.c.
struct fd *f_get_io(fd_t f);
// The *at() base directory for `path`, honouring the rule that an ABSOLUTE
// path makes dirfd irrelevant -- see the definition in kernel/fs.c for why
// that matters and what it broke. Declared here rather than duplicated because
// it already WAS duplicated, in kernel/fs.c and fs/stat.c, and the fix landed
// in one of them: everything passed except fstatat and statx, which is where
// modern glibc actually goes.
struct fd *at_fd_for_path(fd_t f, const char *path);
// What most *at() calls do first: read the name at `path_addr` into `path`
// (MAX_PATH bytes) and find the directory it is relative to. Returns 0, the
// name's error, or _EBADF.
int at_path_read(fd_t at_f, guest_addr_t path_addr, char *path, struct fd **at);
struct fd *f_get_retain(fd_t f);
// steals a reference to the fd, gives it to the table on success and destroys it on error
// flags is checked for O_CLOEXEC and O_NONBLOCK
fd_t f_install(struct fd *fd, int flags);
// Whether f_install would find a descriptor now (accept4 asks first).
bool f_has_room(void);
// Install at an exact number rather than the lowest free one, growing the
// table if needed. For kernel/checkpoint.c, where the number is part of what
// is being restored. Takes ownership of `fd` either way.
int fdtable_install_at(struct fdtable *table, fd_t f, struct fd *fd, bool cloexec);
int f_close(fd_t f);

// Write a FUSE file's shared mapping back to its daemon (fs/fuse.c). A no-op
// for every other kind of fd, so msync can call it for any file-backed
// mapping without knowing what is behind it.
int fuse_fd_msync_writeback(struct fd *fd);

#endif
