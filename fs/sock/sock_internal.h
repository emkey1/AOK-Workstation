// Private to the files that were fs/sock.c: what they share.
#ifndef FS_SOCK_SOCK_INTERNAL_H
#define FS_SOCK_SOCK_INTERNAL_H

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#if defined(__APPLE__)
#include <net/if_dl.h>
#endif
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include "fs/sock/net_emul_far.h"
#include "kernel/ipc_ns.h"
#include "kernel/net_ns.h"
#include "kernel/pid_ns.h"
#include "util/wait_spin.h"
#include "kernel/user_ns.h"
#include "kernel/calls.h"
#include "kernel/sysctl.h"
#include "kernel/checkpoint.h"
#include "kernel/native.h"
#include "kernel/notify.h"
#include "kernel/posix_acl.h"
#include "kernel/task.h"
#include "fs/fd.h"
#include "fs/inode.h"
#include "fs/net_route.h"
#include "fs/path.h"
#include "fs/proc.h"
#include "fs/poll.h"
#include "fs/real.h"
#include "fs/net_stack.h"
#include "fs/net_vif.h"
#include "fs/net_bridge.h"
#include "fs/sock.h"
#include "fs/sock_ckpt.h"
#include "fs/sock/net_main.h"
#include "util/timer.h"
#include "debug.h"

#define SOCKET_TYPE_MASK 0xf

#define NLMSG_ALIGNTO 4
#define NLMSG_ALIGN(len) (((len) + NLMSG_ALIGNTO - 1) & ~(NLMSG_ALIGNTO - 1))
#define NLMSG_HDRLEN ((int) NLMSG_ALIGN(sizeof(struct nlmsghdr_)))
#define NLA_ALIGNTO 4
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))

#define NLMSG_NOOP_ 1
#define NLMSG_ERROR_ 2
#define NLMSG_DONE_ 3

#define NLM_F_REQUEST_ 0x1
#define NLM_F_MULTI_ 0x2
#define NLM_F_ACK_ 0x4
#define NLM_F_ROOT_ 0x100
#define NLM_F_MATCH_ 0x200
#define NLM_F_DUMP_ (NLM_F_ROOT_ | NLM_F_MATCH_)

// NETLINK_AUDIT message types and status flags (linux/audit.h)
#define NLMSG_MIN_TYPE_ 0x10
#define AUDIT_GET_ 1000
#define AUDIT_SET_ 1001
#define AUDIT_LIST_ 1002 // removed legacy binary rule API; kernel: EOPNOTSUPP
#define AUDIT_ADD_ 1003
#define AUDIT_DEL_ 1004
#define AUDIT_USER_ 1005
#define AUDIT_ADD_RULE_ 1011
#define AUDIT_DEL_RULE_ 1012
#define AUDIT_LIST_RULES_ 1013
#define AUDIT_TRIM_ 1014
#define AUDIT_MAKE_EQUIV_ 1015
#define AUDIT_TTY_GET_ 1016
#define AUDIT_TTY_SET_ 1017
#define AUDIT_SET_FEATURE_ 1018
#define AUDIT_GET_FEATURE_ 1019
#define AUDIT_SIGNAL_INFO_ 1010
#define AUDIT_FIRST_USER_MSG_ 1100
#define AUDIT_LAST_USER_MSG_ 1199
#define AUDIT_FIRST_USER_MSG2_ 2100
#define AUDIT_LAST_USER_MSG2_ 2999

#define AUDIT_STATUS_ENABLED_ 0x0001
#define AUDIT_STATUS_FAILURE_ 0x0002
#define AUDIT_STATUS_PID_ 0x0004
#define AUDIT_STATUS_RATE_LIMIT_ 0x0008
#define AUDIT_STATUS_BACKLOG_LIMIT_ 0x0010

// struct audit_status, current (v11-field) layout; older libaudits copy a
// prefix, newer ones the whole thing, both driven by the reply length.
struct audit_status_ {
    uint32_t mask;
    uint32_t enabled;
    uint32_t failure;
    uint32_t pid;
    uint32_t rate_limit;
    uint32_t backlog_limit;
    uint32_t lost;
    uint32_t backlog;
    uint32_t feature_bitmap;
    uint32_t backlog_wait_time;
    uint32_t backlog_wait_time_actual;
};

struct audit_features_ {
    uint32_t vers;
    uint32_t mask;
    uint32_t features;
    uint32_t lock;
};

#define SOCK_DIAG_BY_FAMILY_ 20

// A socket's network namespace, as an nsfs fd. Privileged on Linux -- it
// needs CAP_SYS_ADMIN in the target namespace -- and EPERM without it.
#define SIOCGSKNS_ 0x894c
#define SIOCGSTAMP_ 0x8906
#define SIOCGSTAMPNS_ 0x8907
#define SIOCATMARK_ 0x8905
#define SIOCOUTQNSD_ 0x894b
#define SIOCSIFMTU_ 0x8922
#define SIOCGIFNAME_ 0x8910
#define SIOCGIFCONF_ 0x8912
#define SIOCGIFFLAGS_ 0x8913
#define SIOCSIFFLAGS_ 0x8914
#define SIOCSIFADDR_ 0x8916
#define SIOCDIFADDR_ 0x8936
#define SIOCSIFDSTADDR_ 0x8918
#define SIOCSIFBRDADDR_ 0x891a
#define SIOCSIFNETMASK_ 0x891c
#define SIOCSIFNAME_ 0x8923
#define SIOCSIFHWADDR_ 0x8924
#define SIOCGIFADDR_ 0x8915
#define SIOCGIFDSTADDR_ 0x8917
#define SIOCGIFBRDADDR_ 0x8919
#define SIOCGIFNETMASK_ 0x891b
#define SIOCGIFMETRIC_ 0x891d
#define SIOCGIFMTU_ 0x8921
#define SIOCGIFINDEX_ 0x8933
#define SIOCGIFTXQLEN_ 0x8942
#define SIOCSIFTXQLEN_ 0x8943
#define SIOCGIFHWADDR_ 0x8927
#define SIOCBRADDBR_ 0x89a0
#define SIOCBRDELBR_ 0x89a1
#define SIOCBRADDIF_ 0x89a2
#define SIOCBRDELIF_ 0x89a3
#define SIOCDARP_ 0x8953
#define SIOCGARP_ 0x8954
#define SIOCSARP_ 0x8955

#define IFNAMSIZ_ 16

#define RTM_NEWLINK_ 16
#define RTM_DELLINK_ 17
#define RTM_GETLINK_ 18
#define RTM_NEWADDR_ 20
#define RTM_DELADDR_ 21
#define RTM_GETADDR_ 22
#define RTM_NEWROUTE_ 24
#define RTM_GETROUTE_ 26
#define RTM_NEWRULE_ 32
#define RTM_DELRULE_ 33
#define RTM_GETRULE_ 34

#define RTNLGRP_LINK_ 1
#define RTNLGRP_IPV4_IFADDR_ 5
#define RTNLGRP_IPV6_IFADDR_ 9
#define RTNLGRP_IPV4_ROUTE_ 7
#define RTNLGRP_IPV4_RULE_ 8
#define RTNLGRP_IPV6_ROUTE_ 11
#define RTNLGRP_IPV6_RULE_ 19

#define IFLA_ADDRESS_ 1
#define IFLA_BROADCAST_ 2
#define IFLA_IFNAME_ 3
#define IFLA_MTU_ 4
#define IFLA_MASTER_ 10
#define IFLA_TXQLEN_ 13
#define IFLA_OPERSTATE_ 16
#define IFLA_CARRIER_ 33
#define IFLA_ALT_IFNAME_ 53

#define IFA_ADDRESS_ 1
#define IFA_LOCAL_ 2
#define IFA_LABEL_ 3
#define IFA_BROADCAST_ 4
#define IFA_FLAGS_ 8
#define IFA_F_PERMANENT_ 0x80
#define IFA_F_SECONDARY_ 0x01
#define IFA_F_NOPREFIXROUTE_ 0x200
#define IFA_CACHEINFO_ 6

#define RTA_DST_ 1
#define RTA_OIF_ 4
#define RTA_PRIORITY_ 6
#define RTA_GATEWAY_ 5
#define RTA_PREFSRC_ 7
#define RTA_TABLE_ 15

#define RT_SCOPE_UNIVERSE_ 0
#define RT_SCOPE_LINK_ 253
#define RT_SCOPE_HOST_ 254

#define RT_TABLE_MAIN_ 254
#define RT_TABLE_LOCAL_ 255
#define RTPROT_KERNEL_ 2
#define RTPROT_RA_ 9
#define RTPROT_BOOT_ 3
#define RTN_UNICAST_ 1
#define RTN_LOCAL_ 2

#define ARPHRD_ETHER_ 1
#define ARPHRD_LOOPBACK_ 772
#define ARPHRD_NONE_ 65534

#define IF_OPER_UNKNOWN_ 0
#define IF_OPER_UP_ 6

#define IFF_UP_LINUX_ 0x1
#define IFF_BROADCAST_LINUX_ 0x2
#define IFF_LOOPBACK_LINUX_ 0x8
#define IFF_POINTOPOINT_LINUX_ 0x10
#define IFF_RUNNING_LINUX_ 0x40
#define IFF_NOARP_LINUX_ 0x80
#define IFF_PROMISC_LINUX_ 0x100
#define IFF_MULTICAST_LINUX_ 0x1000
#define IFF_LOWER_UP_LINUX_ 0x10000

#define TCPF_ALL_ 0xFFF
#define UDIAG_SHOW_NAME_ (1 << 0)

#if defined(__APPLE__)
#define DARWIN_TCPS_ESTABLISHED 4
#endif

struct sockaddr_nl_ {
    uint16_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};

/* Not ifr_name, which glibc's <net/if.h> defines as a macro: undefined here, the host's
   own struct ifreq could not be used in a file that includes this. */
struct ifreq_ {
    char name[IFNAMSIZ_];
    union {
        struct sockaddr_ addr;
        int16_t flags;
        int32_t ifindex;
        int32_t qlen;
        int32_t mtu;
        int32_t metric;
        char pad[24];
    } ifr_ifru;
};

/* Real Linux sizeof(struct ifreq): 32 on a 32-bit guest (i386), 40 on a
   64-bit guest (amd64/arm64/riscv64) -- struct ifmap's "unsigned long"
   fields double in size, growing the ifr_ifru union. All the fields iSH
   actually reads/writes (ifr_name, ifr_flags, ifr_ifindex, ifr_qlen) sit
   within the first 20 bytes, so struct ifreq_ above (which mirrors the
   64-bit layout) is reused for both; only the copy size to/from guest
   memory needs to vary. Copying the 64-bit size for a 32-bit guest would
   write 8 bytes past its ifreq buffer into whatever guest memory follows. */
#define IFREQ_SIZE_32_ 32
#define IFREQ_SIZE_64_ (sizeof(struct ifreq_))

struct sockaddr_in_ {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

struct sockaddr_in6_ {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    struct in6_addr sin6_addr;
    uint32_t sin6_scope_id;
};

/* struct ifreq's union is sized to fit struct ifmap, whose "unsigned long"
   fields are 8 bytes on a 64-bit guest vs 4 on a 32-bit guest -- so
   sizeof(struct ifreq) is 40 on amd64/arm64/riscv64 but only 32 on i386.
   SIOCGIFCONF's ifc_buf is an array of these, so the entry stride must
   match the guest's real ifreq size or busybox/net-tools reads every
   entry past the first at the wrong offset (and miscomputes the device
   count from ifc_len / sizeof(struct ifreq)). */
struct guest_ifreq_addr32_ {
    char name[IFNAMSIZ_];
    struct sockaddr_in_ guest_addr;
};

struct guest_ifreq_addr64_ {
    char name[IFNAMSIZ_];
    struct sockaddr_in_ guest_addr;
    uint8_t __pad[8];
};

/* struct ifconf's layout depends on the guest pointer size: on a 32-bit
   guest (i386) it's a packed 8 bytes (len + 4-byte ptr), but on a 64-bit
   guest (amd64/arm64/riscv64) the ifc_buf pointer is 8-byte aligned, so
   there are 4 bytes of padding between ifc_len and ifc_buf, making the
   struct 16 bytes. Using the wrong layout for a 64-bit guest reads the
   padding as the buffer pointer (always 0), silently dropping every
   ifreq entry and leaving busybox/net-tools ifconfig's buffer zeroed --
   producing an empty ifr_name and "Device not found". */
struct guest_ifconf32_ {
    int32_t guest_len;
    uint32_t guest_buf;
};

struct guest_ifconf64_ {
    int32_t guest_len;
    int32_t __pad;
    guest_addr_t guest_buf;
};

struct nlmsghdr_ {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
};

struct nlmsgerr_ {
    int32_t error;
    struct nlmsghdr_ msg;
};

struct nlattr_ {
    uint16_t nla_len;
    uint16_t nla_type;
};

struct ifinfomsg_ {
    uint8_t ifi_family;
    uint8_t __ifi_pad;
    uint16_t ifi_type;
    int32_t ifi_index;
    uint32_t ifi_flags;
    uint32_t ifi_change;
};

struct ifaddrmsg_ {
    uint8_t ifa_family;
    uint8_t ifa_prefixlen;
    uint8_t ifa_flags;
    uint8_t ifa_scope;
    uint32_t ifa_index;
};

struct rtgenmsg_ {
    uint8_t rtgen_family;
};

struct rtmsg_ {
    uint8_t rtm_family;
    uint8_t rtm_dst_len;
    uint8_t rtm_src_len;
    uint8_t rtm_tos;
    uint8_t rtm_table;
    uint8_t rtm_protocol;
    uint8_t rtm_scope;
    uint8_t rtm_type;
    uint32_t rtm_flags;
};

struct inet_diag_sockid_ {
    uint16_t idiag_sport;
    uint16_t idiag_dport;
    uint32_t idiag_src[4];
    uint32_t idiag_dst[4];
    uint32_t idiag_if;
    uint32_t idiag_cookie[2];
};

struct inet_diag_req_v2_ {
    uint8_t sdiag_family;
    uint8_t sdiag_protocol;
    uint8_t idiag_ext;
    uint8_t pad;
    uint32_t idiag_states;
    struct inet_diag_sockid_ id;
};

struct inet_diag_msg_ {
    uint8_t idiag_family;
    uint8_t idiag_state;
    uint8_t idiag_timer;
    uint8_t idiag_retrans;
    struct inet_diag_sockid_ id;
    uint32_t idiag_expires;
    uint32_t idiag_rqueue;
    uint32_t idiag_wqueue;
    uint32_t idiag_uid;
    uint32_t idiag_inode;
};

struct unix_diag_req_ {
    uint8_t sdiag_family;
    uint8_t sdiag_protocol;
    uint16_t pad;
    uint32_t udiag_states;
    uint32_t udiag_ino;
    uint32_t udiag_show;
    uint32_t udiag_cookie[2];
};

struct unix_diag_msg_ {
    uint8_t udiag_family;
    uint8_t udiag_type;
    uint8_t udiag_state;
    uint8_t pad;
    uint32_t udiag_ino;
    uint32_t udiag_cookie[2];
};

// Generic netlink (NETLINK_GENERIC): just enough of the genl controller to
// resolve the TASKSTATS family, plus TASKSTATS_CMD_GET itself. This is
// iotop's only per-pid data source (it hard-exits if genl taskstats is
// unavailable); pidstat and others use it too. Constants match
// <linux/genetlink.h> and <linux/taskstats.h>.
#define GENL_ID_CTRL_ 0x10
#define CTRL_CMD_NEWFAMILY_ 1
#define CTRL_CMD_GETFAMILY_ 3
#define CTRL_ATTR_FAMILY_ID_ 1
#define CTRL_ATTR_FAMILY_NAME_ 2
#define CTRL_ATTR_VERSION_ 3
#define CTRL_ATTR_HDRSIZE_ 4
#define CTRL_ATTR_MAXATTR_ 5

// Real kernels allocate taskstats' family id dynamically (>= GENL_START_ALLOC
// = 0x13); userspace must resolve it by name, so any fixed value here is fine.
#define GENL_FAMILY_TASKSTATS_ 0x16
#define TASKSTATS_GENL_NAME_ "TASKSTATS"
#define TASKSTATS_GENL_VERSION_ 0x1

#define TASKSTATS_CMD_GET_ 1
#define TASKSTATS_CMD_NEW_ 2
#define TASKSTATS_CMD_ATTR_PID_ 1
#define TASKSTATS_CMD_ATTR_TGID_ 2
// Registering a cpumask asks the kernel to push a record for every process
// that exits, instead of answering one query at a time. It is how atopacctd
// (and anything else wanting exit accounting without BSD acct) listens.
#define TASKSTATS_CMD_ATTR_REGISTER_CPUMASK_ 3
#define TASKSTATS_CMD_ATTR_DEREGISTER_CPUMASK_ 4
#define TASKSTATS_TYPE_PID_ 1
#define TASKSTATS_TYPE_TGID_ 2
#define TASKSTATS_TYPE_STATS_ 3
#define TASKSTATS_TYPE_AGGR_PID_ 4
#define TASKSTATS_TYPE_AGGR_TGID_ 5

struct genlmsghdr_ {
    uint8_t cmd;
    uint8_t version;
    uint16_t reserved;
};
#define GENL_HDRLEN_ NLMSG_ALIGN(sizeof(struct genlmsghdr_))

// struct taskstats at TASKSTATS_VERSION 8 (ends at freepages_delay_total),
// the newest version that contains nothing we can't at least plausibly fill.
// The struct is append-only across versions and readers are told which
// version they got via ->version, so tools bundling newer headers (iotop
// ships v14/v15) read the common prefix. The explicit aligned(8) attributes
// mirror the uapi header and make the layout identical on i386 and x86_64
// guests and the host.
#define TASKSTATS_VERSION_ 8
#define TS_COMM_LEN_ 32
struct taskstats_ {
    uint16_t version;
    uint32_t ac_exitcode;
    uint8_t ac_flag;
    uint8_t ac_nice;
    uint64_t cpu_count __attribute__((aligned(8)));
    uint64_t cpu_delay_total;
    uint64_t blkio_count;
    uint64_t blkio_delay_total;
    uint64_t swapin_count;
    uint64_t swapin_delay_total;
    uint64_t cpu_run_real_total;
    uint64_t cpu_run_virtual_total;
    char ac_comm[TS_COMM_LEN_];
    uint8_t ac_sched __attribute__((aligned(8)));
    uint8_t ac_pad[3];
    uint32_t ac_uid __attribute__((aligned(8)));
    uint32_t ac_gid;
    uint32_t ac_pid;
    uint32_t ac_ppid;
    uint32_t ac_btime;
    uint64_t ac_etime __attribute__((aligned(8)));
    uint64_t ac_utime;
    uint64_t ac_stime;
    uint64_t ac_minflt;
    uint64_t ac_majflt;
    uint64_t coremem;
    uint64_t virtmem;
    uint64_t hiwater_rss;
    uint64_t hiwater_vm;
    uint64_t read_char;
    uint64_t write_char;
    uint64_t read_syscalls;
    uint64_t write_syscalls;
    uint64_t read_bytes;
    uint64_t write_bytes;
    uint64_t cancelled_write_bytes;
    uint64_t nvcsw;
    uint64_t nivcsw;
    uint64_t ac_utimescaled;
    uint64_t ac_stimescaled;
    uint64_t cpu_scaled_run_real_total;
    uint64_t freepages_count;
    uint64_t freepages_delay_total;
};
_Static_assert(sizeof(struct taskstats_) == 328, "taskstats v8 must be 328 bytes");

// Delivers one notification (built via the callback) to every registered
// netlink socket whose netlink_groups has `group`'s bit set. Takes a
// temporary fd_retain_if_live() reference per candidate so a concurrent
// sock_close() can't free the fd out from under this thread; releases it
// (via fd_close, ordinary refcounted release, not a real close since this
// is not the last reference while the guest still holds its own) before
// moving to the next one. poll_wakeup() is called with no lock of ours
// held -- netlink_append_nlmsg takes and releases netlink_reply_lock
// internally, so by the time we call poll_wakeup() here we hold nothing
// that fd's own sock_poll could need, avoiding the lock-order hazard
// documented on poll_wakeup itself (see fs/poll.c).
#define NETLINK_NOTIFY_MAX_CANDIDATES 64


#define NET_NS_MAX_VIFS 64


// Linux's socket-buffer conventions, as the guest observes them.
// SOCK_MIN_RCVBUF/SOCK_MIN_SNDBUF are the floors sock_setsockopt applies
// after doubling; SOCK_MEM_MAX is net.core.{r,w}mem_max, which AOK already
// reports as 212992 in /proc/sys/net/core (fs/proc/sys.c) -- the two have to
// agree, or a program that reads the limit and then sets it gets a different
// number back.
#define SOCK_MIN_RCVBUF 2304

#define SOCK_MIN_SNDBUF 4608

#define SOCK_MEM_MAX 212992

// Must be a macro, not a function: it plants the sigsetjmp unwind point (via
// sigunwind_start) that sigusr1_handler siglongjmps back to while the CALLER
// is blocked in the host syscall. As a function, that jump targeted this
// helper's dead stack frame -- it "worked" often enough to look fine, but the
// local oldmask it then restored with SIG_SETMASK had been clobbered by the
// blocking call's frames, so the thread's host signal mask became garbage.
// When the garbage included SIGUSR1, the thread went permanently deaf to
// task_poke, and its next blocking socket call hung unkillably (stress-ng's
// network sweep wedged in recvfrom with SIGALRM+SIGCHLD pending and unblocked).
// Same rule as sigunwind_start itself: see util/sync.h.
//
// The explicit SIG_UNBLOCK before entering the syscall mirrors fs/poll.c:
// guest sigprocmask only changes the guest-level mask, so make sure the host
// mask can never silently suppress the poke.
#define socket_blocking_syscall_begin(oldmask_p) ({ \
    bool __sbsb_ok; \
    sigset_t __sbsb_sigusr1; \
    sigemptyset(&__sbsb_sigusr1); \
    sigaddset(&__sbsb_sigusr1, SIGUSR1); \
    pthread_sigmask(SIG_BLOCK, &__sbsb_sigusr1, (oldmask_p)); \
    if (sigunwind_start()) { \
        pthread_sigmask(SIG_SETMASK, (oldmask_p), NULL); \
        errno = EINTR; \
        __sbsb_ok = false; \
    } else if (socket_guest_signal_pending()) { \
        sigunwind_end(); \
        pthread_sigmask(SIG_SETMASK, (oldmask_p), NULL); \
        errno = EINTR; \
        __sbsb_ok = false; \
    } else { \
        pthread_sigmask(SIG_SETMASK, (oldmask_p), NULL); \
        pthread_sigmask(SIG_UNBLOCK, &__sbsb_sigusr1, NULL); \
        __sbsb_ok = true; \
    } \
    __sbsb_ok; \
})

// SO_RCVTIMEO/SO_SNDTIMEO used to be enforced by the host kernel, because the
// host call was the blocking one. Now that the wait is emulated, so is the
// timeout. Linux's is a budget for time spent *waiting* within one syscall
// rather than a per-wait limit, so the caller owns this state and passes the
// same one to every wait the call makes: a MSG_WAITALL recv that wakes ten
// times still gets a single deadline. Resolved lazily on the first wait, which
// keeps the getsockopt off the path of a call that never blocks.
struct socket_io_wait {
    bool resolved;
    bool has_deadline;
    struct timespec deadline;
    // The call's turn at trying again before it sleeps (socket_wait_ready):
    // 0 not begun, 1 trying, 2 over.
    int spin_state;
    struct wait_spin spin;
    // A datagram found its receiver's queue full. The host does not wait for that
    // and has no event for it, so the call sleeps a little and tries again.
    bool queue_full;
};

// An ICMP socket of a private network namespace, and what is queued to it.
// `id` is a ping socket's (SOCK_DGRAM): the one its requests carry and the
// replies it hears have, 0 for none yet. `here` and `peer` are the addresses it
// is bound and connected to. Those are under icmp_socks_lock.
//
// Where each message queued to the socket came from, in the order
// they are queued: what a receive reports as the sender, which the host pair
// cannot say (its other end is always the one sender). A message for which
// there is no room here is not queued either, so the two stay in step.
#define NET_EMUL_ICMP_FROM_MAX 1024

struct net_emul_icmp_from {
    struct list links;          // the ICMP sockets there are
    struct fd *sock;
    uint16_t id;                // in network order
    bool here_set, peer_set;
    uint8_t here[16], peer[16];
    lock_t lock;
    unsigned head, count;
    struct {
        bool v6;
        uint8_t ttl;
        uint8_t addr[16];
    } from[NET_EMUL_ICMP_FROM_MAX];
};

struct inet_bind_info {
    sa_family_t family;
    uint16_t port;
    bool wildcard;
    bool v6only;        // IPV6_V6ONLY; filled by inet_bind_info_for_sock
    uint32_t scope_id;
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } addr;
};

struct unix_abstract {
    unsigned refcount;
    uint32_t hash;
    size_t name_len;
    char *name;
    uint32_t socket_id;
    int socket_type; // of the socket bound here; see inode_data.socket_type
    // The network namespace the name is in (kernel/net_ns.h): an abstract
    // name is found only from the namespace it was bound in. Compared, never
    // followed -- the socket bound here is what holds the namespace.
    const struct net_namespace *net_ns;
    // What the socket bound here was made under, one reference.
    struct landlock_domain *landlock;
    struct list links;
};

// Per-datagram sender credentials for AF_LOCAL SOCK_DGRAM sockets: every
// guest datagram travels on the host socket with this header prepended
// (added by every send path, stripped by every recv path), so the sender's
// guest ucred arrives WITH the datagram -- no side-channel queues, no
// ordering races, MSG_PEEK-safe by construction. Linux attaches the
// SENDER's credentials to each unix datagram; the connected-peer cred this
// codebase already tracked (unix_peer_cred) is only correct for stream/
// connected pairs, not for many-senders-one-receiver datagram sockets like
// systemd's /run/systemd/notify. Without per-datagram creds, systemd drops
// every sd_notify READY=1 ("Got notification datagram lacking valid
// credential information, ignoring"), so every Type=notify service
// (journald, udevd, userdbd, ...) hangs in "activating" until its start
// timeout. All ends of a guest unix dgram socket live inside this emulator
// (the host-side socket files are private to it), so the wire format is
// ours to define.
struct unix_dgram_cred_hdr {
    uint32_t magic;
    struct ucred_ cred;
    // SCM_RIGHTS on a unix DGRAM socket travels in-band: a nonzero cookie
    // references a struct scm parcel in the unix_dgram_scm registry (next
    // to scm_free). The stream transport's peer-queue can't work here --
    // dgram sendmsg with msg_name has no unix_peer, which made every such
    // send fail EPIPE. systemd leans on exactly this: sd_notify FDSTORE
    // pushes (logind's session leader pidfds, udevd's inotify fd, ...) go
    // over the /run/systemd/notify DGRAM socket, and the EPIPE surfaced as
    // "Failed to push leader pidfd for session 'c1', ignoring: Broken
    // pipe" with session scopes never getting their PIDFD tracking.
    uint64_t scm_cookie;
    // The sender's own name as it is told of it (what recvfrom and recvmsg give
    // the receiver, who answers there), 0 long if it has none. In the datagram
    // because the sender may be closed, or its path renamed, before it is read.
    // It was given as an address of no name at all, and a server that answers
    // whoever wrote to it could answer nobody.
    uint8_t name_len;
    char name[UNIX_NAME_MAX_];
};

#define UNIX_DGRAM_CRED_MAGIC 0x1D6CC12D

// AF_UNIX SOCK_SEQPACKET, which the host does not have: macOS answers
// EPROTONOSUPPORT for it from socket() and socketpair() alike (measured), and
// the iOS sandbox EPERM, so it rides on a host SOCK_STREAM
// (unix_seqpacket_fallback_needed). A stream has no message boundaries, and
// SEQPACKET is boundaries: one receive is one message, a short buffer
// truncates it (MSG_TRUNC) and the rest of it is gone, and a send is all of a
// message or none of it. Carried as bytes, three sends of 1, 2 and 4 bytes
// came back as one 7-byte read, and a program then waiting for the second
// message waited for ever.
//
// So every message travels as a frame: this header, then the payload. Both
// ends are guest sockets in this emulator -- a host process cannot make one
// to talk to -- so the wire format is ours, as it is for
// unix_dgram_cred_hdr, whose credentials and in-band SCM_RIGHTS cookie this
// carries the same way.
struct unix_seqpacket_hdr {
    uint32_t magic;
    uint32_t len;           // payload bytes after the header
    uint64_t scm_cookie;    // SCM_RIGHTS parcel (unix_dgram_scm registry), or 0
    struct ucred_ cred;     // the sender's, for SO_PASSCRED
};

#define UNIX_SEQPACKET_MAGIC 0x5E9AC4E7

// The most one send or receive call moves: kernel/fs.c's MAX_RW_COUNT, which
// is what read and write on the same descriptor are held to.
#define SOCK_MAX_IO ((size_t) 16 * 1024 * 1024)

int_t sys_send(fd_t sock_fd, addr_t buf, dword_t len, int_t flags);
int_t sys_recv(fd_t sock_fd, addr_t buf, dword_t len, int_t flags);
#pragma GCC visibility push(hidden)
// Declared in fs/sock.h too; hidden here so these files reach it directly,
// as they did when they were one file, rather than through the GOT.
extern const struct fd_ops socket_fdops __attribute__((visibility("hidden")));
int netlink_append_attr_raw(char *buf, size_t cap, size_t *len_io, uint16_t type,
        const void *data, size_t data_len);
uint32_t netlink_linux_if_flags(unsigned host_flags);
extern lock_t netlink_notify_registry_lock;
extern struct list netlink_notify_registry;
void netlink_notify_register(struct fd *sock);
void netlink_notify_unregister(struct fd *sock);
unsigned net_ns_lo_flags(struct net_namespace *ns);
int netlink_handle_route_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len);
extern lock_t peer_lock;
bool sock_debug_comm(const char *comm);
void sock_debug_event(const char *op, struct fd *sock, ssize_t result, int mapped_err);
void sock_debug_guest_sockaddr(const char *op, struct fd *sock,
        guest_addr_t sockaddr_addr, uint_t sockaddr_len);
bool sock_trace_enabled(void);
void sock_x11_event(const char *op, struct fd *sock, ssize_t result, int err, size_t requested);
bool sock_tcp_unconnected(struct fd *fd);
#if defined(__APPLE__)
// The state of a host TCP socket, a TCPS_* number, of the one that
// TCP_CONNECTION_INFO says.
int sock_darwin_tcp_state(struct fd *fd, int state);
#endif
// SO_PEEK_OFF. Where the next peek of a stream starts; a peek there, as recvmsg,
// which says EAGAIN when all there is has been peeked at (*nap: a wait is to look
// again soon, since the host calls that socket readable); and what `n` bytes read
// or peeked at do to the offset.
size_t sock_peek_offset(const struct fd *sock, int host_flags);
ssize_t sock_peek_past(struct fd *sock, struct msghdr *msg, size_t skip, int host_flags, bool *nap);
void sock_peek_moved(struct fd *sock, bool peek, size_t n);
size_t sock_iov_requested(const struct iovec *iov, size_t iovlen);
bool sock_is_devlog_sink(const struct fd *sock);
bool sock_is_initctl_sink(const struct fd *sock);
bool guest_sockaddr_is_devlog(guest_addr_t sockaddr_addr, uint_t sockaddr_len);
bool guest_sockaddr_is_initctl(guest_addr_t sockaddr_addr, uint_t sockaddr_len);
bool guest_sockaddr_is_abstract_local(guest_addr_t sockaddr_addr, uint_t sockaddr_len);
int sock_host_so_error(int real_fd, int *so_error, socklen_t *len);
bool sock_host_write_side_is_over(struct fd *sock);
void sock_trace_tcp_info(const char *label, struct fd *sock);
bool socket_guest_signal_pending(void);
bool socket_should_retry_io_eintr(struct fd *sock, int real_flags);
bool socket_call_is_blocking(struct fd *sock, int real_flags);
bool socket_should_retry_io_eagain(struct fd *sock, int real_flags);
bool socket_should_map_unix_eperm_to_eagain(struct fd *sock, int real_flags);
void socket_blocking_syscall_end(void);
void socket_force_host_nonblock(struct fd *sock);
int socket_intr_errno(struct fd *sock, short events, struct socket_io_wait *wait);
int socket_wait_ready(struct fd *sock, short events, struct socket_io_wait *wait);
// A datagram socket with an error to report that the host knows nothing of; and
// its sleepers are to look for one.
bool sock_failed_dgram(const struct fd *sock);
void socket_wait_wake(struct fd *sock);
// After a send that failed: a full queue is Linux's EAGAIN, and the host's ENOBUFS.
void unix_dgram_queue_full(struct fd *sock, struct socket_io_wait *wait);
void unix_host_buffers_init(struct fd *sock);
void unix_host_buffers(struct fd *sock, uint32_t sndbuf);
bool unix_dgram_too_long(struct fd *sock, size_t len);
// sendmsg, and a shutdown's EPIPE: this socket's own, or its receiver's.
ssize_t unix_dgram_host_sendmsg(struct fd *sock, const struct msghdr *msg, int real_flags);
bool sock_host_is_unix_dgram(const struct fd *sock);
ssize_t host_unix_dgram_sendmsg(int fd, const struct msghdr *msg, int flags);
// Whether a receive that found nothing (errno) is at the end: a datagram socket that
// was shut for reading, which says so to a call that would wait.
bool unix_dgram_read_over(struct fd *sock, int real_flags);
// What shutdown does to one, and to a connection's two ends (peer_lock held).
void unix_dgram_shut(struct fd *sock, uint8_t bits);
void unix_dgram_shut_over(struct fd *sock);      // (closed)
void unix_conn_shut_locked(struct fd *sock);
void socket_iov_advance(struct iovec *iov, int *iovlen, size_t consumed);
bool socket_is_stream(struct fd *sock);
bool socket_tcp_connect_established(struct fd *sock);
bool socket_tcp_connect_write_ready(struct fd *sock);
int socket_finish_blocking_connect(struct fd *sock);
void sock_trace(const char *op, struct fd *sock, ssize_t result, int err_code);
void sock_trace_sockaddr(const char *label, int real_fd);
void sock_trace_write_preview(struct fd *sock, const void *buf, size_t size);
void sock_trace_iov_preview(struct fd *sock, const struct iovec *iov, size_t iovlen);
bool sock_net_private_inet(const struct fd *sock);
struct fd *sock_net_private_new(int domain, int type, int protocol, bool icmp);
unsigned net_vif_linux_flags(const struct net_vif_info *vif);
int sock_net_dest_gate(const struct fd *sock, const void *addr);
struct net_fwd_path;
// What it was told to send with (IP_TTL, IPV6_UNICAST_HOPS), or 0.
uint8_t sock_ttl(struct fd *sock, bool v6);
bool net_emul_addr_bytes(const void *addr, uint8_t out[16]);
void inet_write_scope(void *addr, int index);
int sock_link_scope(struct fd *sock, const void *addr, bool connecting);
int net_emul_scope(const void *dest);
void net_emul_write_addr(const struct fd *sock, void *addr, uint_t *addr_len,
        bool v6, const uint8_t *bytes, uint16_t port);
void inet_write_addr(int domain, void *addr, uint_t *addr_len, bool v6, const uint8_t *bytes, uint16_t port);
int sock_net_private_bind(struct fd *sock, void *addr, size_t addr_len);
bool sock_net_emul_dgram(const struct fd *sock);
int net_emul_bind_port(struct fd *sock, uint16_t port, bool wildcard);
void net_emul_release(struct fd *sock);
int net_emul_route(struct fd *sock, const void *dest, int oif, bool *v6, uint8_t src[16], uint8_t dst[16]);
void net_emul_connected(struct fd *sock, bool v6, const uint8_t *src, const uint8_t *dst);
void net_emul_disconnected(struct fd *sock);
int net_emul_dest(struct fd *sock, void *addr, uint_t *addr_len, bool connecting, int oif, struct net_fwd_path *path);
void net_emul_listening(const struct fd *sock);
uint32_t net_emul_id_of(const void *addr, uint_t addr_len);
void net_emul_from_host(const struct fd *sock, void *addr, uint_t *addr_len);
bool net_emul_peer_dst(const void *addr, uint_t addr_len, bool *v6, uint8_t dst[16]);
// Where a datagram from the host address `addr` was sent to, the address an answer
// leaves from (`local`), and the interface it came in by. False when that is not known.
bool net_emul_dgram_to(const struct fd *sock, const void *addr, uint_t addr_len, bool *v6, uint8_t dst[16],
        uint8_t local[16], int *ifindex, int32_t *ttl);
// Is the address no one's but for many: a group's, everybody's, a subnet's broadcast?
bool net_emul_for_many(const struct net_namespace *ns, bool v6, const uint8_t *addr);
bool sock_may_broadcast(const struct fd *sock, const uint8_t *dst);
// SO_BINDTODEVICE there: the link, 0 for none; and binding to it (_ENODEV).
int net_emul_device(const struct fd *sock);
int net_emul_bind_device(struct fd *sock, int index);
// The two ends of a TCP connection, `id` being the client's binding (end 0; the
// accepted socket is 1); what a poll says of one, given what the host says; and
// what a close, a shutdown and a write to nobody make of it.
void net_emul_paired(struct fd *sock, uint32_t id, int end, uint32_t listener);
void net_emul_unlisten(struct fd *sock);
void net_emul_unpaired(struct fd *sock, bool broken);
// Bound again to what bind() gave it, if it did, with its host socket another one.
int net_emul_renewed(struct fd *sock);
int net_emul_pair_poll(struct fd *sock, int types);
bool net_emul_pair_over(struct fd *sock);
bool net_emul_pair_takes(struct fd *sock, int error);
enum net_emul_to {
    NET_EMUL_TO_PEER,       // as it is connected
    NET_EMUL_TO_ADDR,
    NET_EMUL_TO_NOBODY,
    NET_EMUL_TO_STACK,
};
// `oif`: the link its packet information names, or 0.
int net_emul_send_dest(struct fd *sock, bool have_addr, void *addr, uint_t *addr_len, int oif,
        enum net_emul_to *to, struct net_fwd_path *path);
// `src` and `dst` are what an ICMPv6 one covers besides.
void net_emul_icmp_set_checksum(uint8_t *msg, size_t len, bool v6, const uint8_t *src, const uint8_t *dst);
void net_emul_icmp_open(struct fd *sock);
void net_emul_icmp_close(struct fd *sock);
bool net_emul_is_ping(const struct fd *sock);
// Give a ping socket the id `id` (network order; 0: one nobody has) unless it
// has one, and note what it is bound and connected to.
void net_emul_icmp_named(struct fd *sock, uint16_t id);
// The TTL of the message at the front, or -1.
int net_emul_icmp_ttl(struct fd *sock);
bool net_emul_icmp_from_take(struct fd *sock, bool peek, bool *v6, uint8_t addr[16]);
void net_emul_icmp_from_report(struct fd *sock, bool have, bool v6, const uint8_t *addr,
        void *out, uint_t *out_len);
ssize_t net_emul_icmp_send(struct fd *sock, const void *data, size_t len, const void *dest);
// What a datagram for nobody is answered with (NET_EMUL_TO_NOBODY).
void net_emul_lost(const struct net_fwd_path *path, const void *data, size_t len);
// What the sender of `data`, which came to nothing on that way, is told: false for nothing.
bool net_lost_said(const struct net_fwd_path *path, const void *data, size_t len, struct net_said *said);

// fs/sock/packet.c
struct sock_filter_op;
struct packet_aux {
    uint32_t status, len, kept;
    uint16_t net;
    int64_t sec;
    int32_t nsec;
};
int packet_socket(dword_t type, dword_t protocol, struct fd **out);
void packet_close(struct fd *sock);
int packet_bind(struct fd *sock, const void *addr, uint_t len);
void packet_name(struct fd *sock, struct sockaddr_ll_ *name, uint_t *len);
int packet_addr_write(guest_addr_t where, const void *name, uint_t room, uint_t len);
int packet_error_take(struct fd *sock);
bool packet_failed(const struct fd *sock);
int packet_poll(struct fd *sock, int types);
int packet_restore(dword_t type, const void *name, struct fd **out);
int packet_stamp(const struct fd *sock, int64_t when[2]);
int packet_mmap(struct fd *sock, struct mem *mem, page_t start, pages_t pages, off_t offset, int prot, int flags);
ssize_t packet_recvmsg(struct fd *sock, struct msghdr *msg, int fake_flags, struct packet_aux *aux);
dword_t packet_queued(struct fd *sock);
ssize_t packet_send(struct fd *sock, const void *data, size_t len, const void *addr, uint_t addr_len);
int packet_filter_set(struct fd *sock, struct sock_filter_op *ops, unsigned count);
unsigned packet_filter_get(struct fd *sock, struct sock_filter_op *out, unsigned max);
// All PACKET_OPTIONS_ that are kept, for a saved session.
void packet_options(struct fd *sock, int32_t *all, bool restore);
int packet_option_set(struct fd *sock, dword_t option, const void *value, dword_t len);
int packet_option_get(struct fd *sock, dword_t option, void *value, dword_t *len);
bool packet_wants_aux(const struct fd *sock);
bool seqpacket_denied_by_host(int domain, int type, int protocol);
int sock_host_socket(int domain, int type, int protocol,
                            int real_domain, int real_type);
bool unix_seqpacket_fallback_needed(int domain, int type, int protocol, int err);
struct fd *sock_getfd(fd_t sock_fd, int_t *err);
uint32_t netlink_next_port_id(void);
size_t netlink_reply_datagram_end_locked(struct fd *sock);
void netlink_reply_reset(struct fd *sock);
bool netlink_opener_capable(struct user_namespace *user_ns, unsigned cap);
int netlink_append_nlmsg(struct fd *sock, uint16_t type, uint16_t flags,
        uint32_t seq, const void *payload, size_t payload_len);
int netlink_append_error(struct fd *sock, uint32_t seq,
        const struct nlmsghdr_ *req, int err_code);
int netlink_append_done(struct fd *sock, uint32_t seq);
void netlink_append_break(struct fd *sock);
bool netlink_ns_capable(struct user_namespace *user_ns, unsigned cap);
struct user_namespace *net_ns_owner(const struct net_namespace *ns);
int netlink_append_done_ex(struct fd *sock, uint32_t seq, uint16_t flags, int32_t status);
bool inet_bind_info_from_sockaddr(const struct sockaddr *sa, struct inet_bind_info *info);
bool sock_host_v6only(struct fd *sock);
bool sock_bound_inet_info(struct fd *other, struct inet_bind_info *info);
bool sock_bound_inet_conflicts(struct fd *sock, const struct inet_bind_info *candidate);
uint32_t unix_socket_next_id(void);
const struct nlattr_ *netlink_attr_find(const void *attrs, size_t len, uint16_t type);
bool netlink_attr_streq(const struct nlattr_ *attr, const char *str);
int netlink_handle_sendmsg(struct fd *sock, const struct msghdr *msg);
int netlink_handle_recvmsg(struct fd *sock, struct msghdr *msg, int fake_flags);
int netlink_sockaddr_write(guest_addr_t sockaddr_addr, const void *sockaddr, uint_t *sockaddr_len);
int unix_socket_get(const char *path_raw, struct fd *bind_fd, uint32_t *socket_id,
                           int *bound_type);
extern lock_t unix_token_lock;
bool unix_token_queue_scm_locked(struct fd *sock, struct scm *scm);
void unix_token_unregister_sender(struct fd *sock);
int unix_socket_send_peer_token(struct fd *sock);
int unix_socket_finish_peer(struct fd *sock);
int unix_abstract_get(const char *name, size_t name_len, struct fd *bind_fd, uint32_t *socket_id,
                             int *bound_type);
void unix_abstract_release(struct unix_abstract *name);
int unix_autobind(struct fd *sock, void *sockaddr, uint_t *sockaddr_len);
int unix_host_sun_path(uint32_t socket_id, struct sockaddr_un *addr, size_t *len_out);
int unix_host_missing_is_refused(struct fd *sock, int err);
int sockaddr_read_bind(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len,
                              struct fd *bind_fd);
int sockaddr_read_type(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len,
                              int *peer_type);
int sockaddr_read(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len);
int sockaddr_write(guest_addr_t sockaddr_addr, void *sockaddr, uint_t buffer_len, uint_t *sockaddr_len);
int inet_nat_bind_fallback(struct fd *sock, struct sockaddr_in *sin, int orig_err);
bool inet_nat_rewrite_dest(struct fd *sock, void *sockaddr);
void inet_nat_rewrite_src(struct fd *sock, void *sockaddr);
void inet_nat_remove_owner(struct fd *fd);
void release_unix_names(struct fd *fd);
void unix_listener_unregister(struct fd *sock);
int scm_check_creds(const struct ucred_ *cred, struct ucred_ *sent);
bool sock_is_unix_dgram(struct fd *sock);
void unix_dgram_cred_hdr_fill(struct fd *sock, struct unix_dgram_cred_hdr *hdr);
int unix_sender_write(struct fd *sock, const struct unix_dgram_cred_hdr *hdr, bool got_message,
        guest_addr_t addr, uint_t room, uint_t *len);
bool sock_is_unix_seqpacket(struct fd *sock);
void unix_seqpacket_host_buffers(struct fd *sock, int size);
void unix_seqpacket_host_init(struct fd *sock);
ssize_t unix_seqpacket_sendmsg(struct fd *sock, const struct msghdr *msg, int flags,
                                      uint64_t scm_cookie, const struct ucred_ *sent_cred);
ssize_t unix_seqpacket_recvmsg(struct fd *sock, struct msghdr *msg, int flags,
                                      struct unix_seqpacket_hdr *hdr);
int unix_seqpacket_queued_bytes(struct fd *sock);
void unix_seqpacket_discard_queue(struct fd *sock);
void unix_dgram_discard_queue(struct fd *sock);
void unix_dgram_repoint(struct fd *sock, const char *path);
// For a saved session: its number here, and whose it is; the number of the one it is
// connected to, or 0; and back again.
bool unix_listener_ckpt(const struct fd *sock, uint32_t *id, struct ucred_ *cred);
uint32_t unix_dgram_ckpt_peer(const struct fd *sock);
void unix_listener_restore(struct fd *sock, const struct ucred_ *cred);
int sock_host_backlog(int domain, int backlog);
void sock_init_emulation_defaults(struct fd *fd);
// msg.c: a guest's control messages. The parse is false for one that is not whole.
struct guest_cmsghdr_marshaled {
    size_t len;
    int_t level;
    int_t type;
};
size_t guest_cmsg_hdr_size(enum guest_abi abi);
bool guest_cmsg_parse(enum guest_abi abi, const uint8_t *buffer, size_t capacity,
        size_t *offset, struct guest_cmsghdr_marshaled *cmsg, const uint8_t **data,
        size_t *data_len);
// fs/sock/udp.c: how one send on a datagram socket goes, from its control
// messages: the host's, UDP_SEGMENT's size (-1: none given), an IPv4 time to
// live (0: none given).
struct inet_send_ctl {
    _Alignas(struct cmsghdr) char control[160];
    size_t len;
    int segment;
    int ttl;
};
int inet_send_ctl_parse(struct fd *sock, enum guest_abi abi, const uint8_t *control, size_t size,
        const struct sockaddr_max_ *name, struct inet_send_ctl *ctl);
// Whether a send is more than one datagram handed over as it is; then
// inet_dgram_send does it, and its result is the call's.
bool inet_dgram_send_wanted(struct fd *sock, int_t flags, const struct inet_send_ctl *ctl);
int_t inet_dgram_send(struct fd *sock, const struct iovec *iov, size_t iov_count,
        const struct sockaddr_max_ *name, uint_t name_len, int_t flags, const struct inet_send_ctl *ctl);
bool sock_is_udp(const struct fd *sock);
// fs/sock/ping.c. An ICMP socket of either kind; and a ping socket on a host
// whose own are not Linux's.
bool sock_is_icmp(const struct fd *sock);
// A send that named somebody, on one that is connected, which Darwin says EISCONN to.
ssize_t sock_icmp_past_peer(struct fd *sock, const struct msghdr *msg, int flags);
// Give it the id `id` (network order, 0 for any): EINVAL if it has one.
int sock_ping_named(struct fd *sock, uint16_t id);
// What it is about to send, made what Linux would send, or refused.
int sock_ping_request(struct fd *sock, const struct iovec *iov, size_t count);
// Whether the next message to be received is one of its replies: 1 or 0, or -1
// with errno. What it would not have heard on Linux is dropped. So for a UDP socket
// that the packet filter has rules about (net_main_heard).
int sock_ping_heard(struct fd *sock);
// Around that and the receive that has what it saw. (Neither blocks.)
void sock_hearing(const struct fd *sock, bool begin);
// sendmsg(2) on a UDP socket's host one, with what Linux does and it does not.
ssize_t udp_host_sendmsg(struct fd *sock, const struct msghdr *msg, int flags);
int udp_host_bind(struct fd *sock, const void *addr, socklen_t len);
void udp_host_buffers_init(struct fd *sock);
// The host's SO_SNDBUF for a guest's: never less than the largest datagram.
int udp_host_sndbuf(int asked);
void udp_uncork(struct fd *sock);
void udp_cork_free(struct fd *sock);
// SO_ATTACH_FILTER on a UDP or ICMP socket: what comes is looked at as it is received or asked
// about (net_main_heard). `ops` is the socket's from here on; NULL takes it off.
struct sock_filter_op;
struct net_stack_ends;
static inline bool sock_is_filtered(const struct fd *sock) {
    return atomic_load(&sock->socket.dgram_filter) != NULL;
}
// Is it run as somebody asks for what has come? (Not if it was run already.)
static inline bool sock_hears_filtered(const struct fd *sock) {
    return sock_is_filtered(sock) && !sock->socket.net_emul_icmp;
}
int dgram_filter_set(struct fd *sock, struct sock_filter_op *ops, unsigned count);
void dgram_filter_free(struct fd *sock);
// A copy of up to `max` of its instructions; how many it has, 0 for none.
unsigned dgram_filter_get(struct fd *sock, struct sock_filter_op *out, unsigned max);
// Does it let the next datagram in, which is from there? And then, of the `n` bytes that
// were received, how many it let in.
bool dgram_filter_takes(struct fd *sock, const struct net_stack_ends *from);
ssize_t dgram_filter_cut(const struct fd *sock, ssize_t n);
// How many bytes of `data` (from the UDP or ICMP header on, or the IP header of a raw
// IPv4 socket's) it lets in: 0 for none of it, SIZE_MAX if there is no filter.
size_t dgram_filter_run(const struct fd *sock, const struct net_stack_ends *from, uint8_t protocol,
        const uint8_t *data, size_t len);
// No message comes to an ICMP socket of a private network meanwhile.
void net_emul_icmp_hold(bool begin);
// fs/sock/opttab.c: the options kept in a table. The first two answer whether
// `option` is one of the table's; then *res is the call's result.
#define SOCKOPT_KEPT_MAX 64
struct sockopt_kept {
    dword_t level, option;
    int64_t value;
};
// What a receive adds to its message's control data (fd->socket.wants).
enum sock_wants {
    SOCK_WANTS_PIDFD = 1 << 0,
    SOCK_WANTS_MARK = 1 << 1,
    SOCK_WANTS_DST4 = 1 << 2,
    SOCK_WANTS_DST6 = 1 << 3,
    SOCK_WANTS_PKTINFO4 = 1 << 4,
    SOCK_WANTS_PKTINFO6 = 1 << 5,
    SOCK_WANTS_INQ = 1 << 6,
    SOCK_WANTS_STAMP = 1 << 7,
    SOCK_WANTS_STAMPNS = 1 << 8,
    SOCK_WANTS_STAMP_NEW = 1 << 9,
    SOCK_WANTS_STAMPNS_NEW = 1 << 10,
    // Of a send, not a receive: UDP_SEGMENT and UDP_CORK.
    SOCK_WANTS_SEGMENT = 1 << 11,
    SOCK_WANTS_CORK = 1 << 12,
    // The TTL of what comes in: only of an ICMP socket AOK answers itself.
    SOCK_WANTS_TTL = 1 << 13,
    // An IPv6 datagram's hop count, and RFC 2292's ways to ask for it and for the
    // packet information, whose messages have the option's own number.
    SOCK_WANTS_HOPS6 = 1 << 14,
    SOCK_WANTS_OLD_HOPS6 = 1 << 15,
    SOCK_WANTS_OLD_PKTINFO6 = 1 << 16,
    SOCK_WANTS_ANY_STAMP = SOCK_WANTS_STAMP | SOCK_WANTS_STAMPNS | SOCK_WANTS_STAMP_NEW | SOCK_WANTS_STAMPNS_NEW,
    // (Packet information is the host's to add.)
    SOCK_WANTS_EXTRA = ~(SOCK_WANTS_PKTINFO4 | SOCK_WANTS_PKTINFO6 | SOCK_WANTS_HOPS6 | SOCK_WANTS_SEGMENT | SOCK_WANTS_CORK),
};
// Has the host say what an IPv6 socket's receives need, which several options share.
void sockopt_host_tell_v6(struct fd *sock);
bool sockopt_table_set(struct fd *sock, dword_t level, dword_t option,
        const char *value, dword_t value_len, int *res);
bool sockopt_table_get(struct fd *sock, dword_t level, dword_t option,
        void *out, dword_t *out_len, int *res);
int sockopt_keep(struct fd *sock, dword_t level, dword_t option, int64_t value);
bool sockopt_kept_value(struct fd *sock, dword_t level, dword_t option, int64_t *value);
unsigned sockopt_kept_list(struct fd *sock, struct sockopt_kept out[SOCKOPT_KEPT_MAX]);
void sockopt_kept_restore(struct fd *sock, const struct sockopt_kept *kept, unsigned count);
void sockopt_kept_inherit(struct fd *from, struct fd *to);
void sockopt_inherit(struct fd *from, struct fd *to);
void sockopt_kept_free(struct fd *sock);
void sockopt_host_apply(struct fd *sock, dword_t level, dword_t option, int64_t value);
// fs/sock/mcast.c: a multicast group a socket is in, and a source it takes from
// that group or refuses. An IPv4 address is the first four bytes.
#define SOCK_MCAST_MAX 32
// SOCK_MCAST_OURS goes with one of the others: on a link of our own, by its index, and
// nothing of the host's.
enum sock_mcast_kind { SOCK_MCAST_ANY, SOCK_MCAST_SOURCE, SOCK_MCAST_BLOCKED, SOCK_MCAST_OURS = 1 << 8 };
struct sock_mcast {
    uint32_t v6, kind, ifindex, ifaddr;
    uint8_t group[16], source[16];
};
bool sock_mcast_option(dword_t level, dword_t option);
int sock_mcast_set(struct fd *sock, dword_t level, dword_t option, const char *value, dword_t len);
unsigned sock_mcast_list(struct fd *sock, struct sock_mcast out[SOCK_MCAST_MAX]);
void sock_mcast_restore(struct fd *sock, const struct sock_mcast *all, unsigned count);
void sock_mcast_free(struct fd *sock);
// The link of our own that what it sends to a group leaves by, as it was told
// (IP_MULTICAST_IF, IPV6_MULTICAST_IF), or 0. And IP_MULTICAST_IF: EADDRNOTAVAIL when
// it is no link of ours.
int sock_mcast_link(struct fd *sock, bool v6);
int sock_mcast_set_link(struct fd *sock, uint32_t ifindex, uint32_t ifaddr);
// Whether what it sends to a group comes back to its own namespace, and how far that goes.
bool sock_mcast_loops(struct fd *sock, bool v6);
uint8_t sock_mcast_ttl(struct fd *sock, bool v6);
bool unix_socket_get_peer_cred(struct fd *sock, struct ucred_ *cred);
// The supplementary groups of a process as they were when its credentials were
// taken, for SO_PEERGROUPS. Shared and never changed; NULL is "not known".
struct unix_groups {
    _Atomic unsigned refs;
    unsigned count;
    uid_t_ gid[];
};
struct unix_groups *unix_groups_now(void);
struct unix_groups *unix_groups_ref(struct unix_groups *groups);
void unix_groups_put(struct unix_groups *groups);
// The peer's, a reference of the caller's own.
struct unix_groups *unix_socket_get_peer_groups(struct fd *sock);
void fill_cred(struct ucred_ *cred);
// A local socket's own credentials are the caller's from now on.
void unix_cred_take(struct fd *sock);
// And its peer's are these, which the client and the server of a connection each
// have from the moment it is made. Caller holds peer_lock.
void unix_peer_cred_set_locked(struct fd *sock, const struct ucred_ *cred, struct unix_groups *groups);
// The process a credential was taken from, with a reference, or NULL if it is
// gone; and a pidfd for it, one for a process that is no more in that case.
struct task *ucred_process(const struct ucred_ *cred);
struct fd *ucred_pidfd(const struct ucred_ *cred);
int_t sys_getpeername_common(fd_t sock_fd, guest_addr_t sockaddr_addr, guest_addr_t sockaddr_len_addr);
bool sockopt_is_linux_soft_unsupported(dword_t level, dword_t option);
void scm_free(struct scm *scm);
struct scm *unix_dgram_scm_take(uint64_t cookie);
bool sock_errqueue_is_inet(const struct fd *sock);
// The errors kept for a socket that asked (fs/sock/errqueue.c): the option has changed;
// is there one; take the first, to free(), and say it as recvmsg does. And the error of a
// call on such a socket, which comes before what the call is for.
struct sock_error {
    struct list links;
    bool v6;
    uint8_t dst[16];        // where what was sent was to go
    uint16_t port;
    struct timeval at;
    struct net_said said;
    uint8_t data[];
};
void sock_errq_option(struct fd *sock);
void sock_errq_close(struct fd *sock);
bool sock_errq_any(const struct fd *sock);
// The host said that nobody has the port: what the queue has of it may come a moment later.
void sock_errq_owes(struct fd *sock);
int sock_errq_pending(struct fd *sock);
struct sock_error *sock_errq_take(struct fd *sock);
ssize_t sock_error_read(const struct fd *sock, const struct sock_error *one, struct msghdr *msg);
// IP_RECVERR's or IPV6_RECVERR's control message, and its length.
unsigned sock_error_say(const struct fd *sock, const struct sock_error *one, uint8_t out[48]);
void sock_translate_err(struct fd *fd, int *err);
int unix_recv_unconnected_err(const struct fd *sock, int err);
int sock_take_pending_error(struct fd *fd);
bool sock_io_drop_peer_gone(struct fd *fd, bool *dropped);
int unix_send_unconnected_err(struct fd *sock, int err);
int inet_send_unconnected_err(struct fd *sock, int err, bool nosignal);
int sock_addr_refused(struct fd *sock, guest_addr_t addr, uint_t len, bool sending);
int sock_addr_readable(guest_addr_t addr, uint_t len);
bool inet_stream_ignores_dest(const struct fd *sock);
#pragma GCC visibility pop

#endif
