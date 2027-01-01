#include <sys/stat.h>
#include <arpa/inet.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#include <sys/ioctl.h>
#include <inttypes.h>
#include <string.h>
#include "kernel/net_ns.h"
#include "kernel/calls.h"
#include "kernel/task.h"
#include "fs/proc.h"
#include "fs/fd.h"
#include "fs/net_route.h"
#include "fs/net_vif.h"
#include "fs/sock.h"
#include "platform/platform.h"
#include "fs/proc/net.h"
#include "util/sync.h"
#include "util/timer.h"

#import <ifaddrs.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <sys/socket.h>
#import <unistd.h>
#if defined(__APPLE__)
#import <net/if_var.h>
#import <net/if_dl.h>
#else
#include <netpacket/packet.h>
#endif
#import <net/if.h>

#if !defined(__APPLE__)
/* iSH's /proc/net code was written against the BSD struct if_data + AF_LINK that
   macOS getifaddrs() returns. On Linux, getifaddrs() hands back a
   struct rtnl_link_stats on AF_PACKET entries; map the field names so the same
   code reads real Linux interface stats. */
#include <linux/if_link.h>
#define AF_LINK AF_PACKET
#define if_data rtnl_link_stats
#define ifi_ibytes rx_bytes
#define ifi_ipackets rx_packets
#define ifi_ierrors rx_errors
#define ifi_iqdrops rx_dropped
#define ifi_imcasts multicast
#define ifi_obytes tx_bytes
#define ifi_opackets tx_packets
#define ifi_oerrors tx_errors
#define ifi_collisions collisions
#endif

// Every interface the host has, with the counters both /proc/net/dev and
// /sys/class/net report. See the comment on struct net_iface_stats for why they
// share this rather than each calling getifaddrs().
// More interfaces than any host plausibly has; a machine with more simply
// reports the first 64 rather than growing an unbounded stack buffer.
#define PROC_NET_DEV_MAX_IFACES 64

static int net_iface_host_snapshot(struct net_iface_stats *out, int max, bool recent);

static int net_iface_snapshot_(struct net_namespace *net_ns, struct net_iface_stats *out, int max, bool recent) {
    // One network's: in a private network namespace that is "lo" and
    // nothing of the host's (kernel/net_ns.h), then its veth and dummy links
    // (fs/net_vif.h). Up or down as the namespace has them; a veth counts
    // what crosses it, the loopback nothing.
    if (net_ns != NULL) {
        if (out != NULL && max >= 1) {
            memset(&out[0], 0, sizeof(out[0]));
            strcpy(out[0].name, "lo");
            out[0].index = 1;           // NET_NS_LO_INDEX (fs/sock)
            out[0].flags = IFF_LOOPBACK | (atomic_load(&net_ns->lo_up) ? IFF_UP | IFF_RUNNING : 0);
            out[0].mtu = 65536;
            out[0].has_mac = true;      // all zero, as a loopback's is
            out[0].has_stats = true;
        }
    }
    int before = net_ns != NULL ? 1 : net_iface_host_snapshot(out, max, recent);
    if (net_ns != NULL || net_vif_any()) {
        struct net_vif_info vifs[PROC_NET_DEV_MAX_IFACES];
        int n = net_vif_list(net_ns, vifs, PROC_NET_DEV_MAX_IFACES);
        for (int i = 0; out != NULL && i < n && i < PROC_NET_DEV_MAX_IFACES && before + i < max; i++) {
            struct net_iface_stats *iface = &out[before + i];
            memset(iface, 0, sizeof(*iface));
            snprintf(iface->name, sizeof(iface->name), "%s", vifs[i].name);
            iface->flags = (vifs[i].broadcast ? IFF_BROADCAST : IFF_POINTOPOINT) |
                (vifs[i].multicast ? IFF_MULTICAST : 0) | (vifs[i].noarp ? IFF_NOARP : 0) |
                (vifs[i].up ? IFF_UP : 0) | (vifs[i].lower_up ? IFF_RUNNING : 0);
            iface->index = (unsigned) vifs[i].index;
            iface->peer_index = vifs[i].kind == NET_VIF_VETH ? (unsigned) vifs[i].peer_index : 0;
            iface->master_index = (unsigned) vifs[i].master_index;
            iface->bridge = vifs[i].kind == NET_VIF_BRIDGE;
            iface->mtu = vifs[i].mtu;
            memcpy(iface->mac, vifs[i].mac, sizeof(iface->mac));
            iface->has_mac = true;
            iface->no_ether = !vifs[i].ether;
            iface->qlen = vifs[i].qlen;
            iface->tun_flags = vifs[i].tun.flags;
            iface->tun_owner = vifs[i].tun.owner;
            iface->tun_group = vifs[i].tun.group;
            iface->has_stats = true;
            iface->rx_bytes = vifs[i].rx_bytes;
            iface->rx_packets = vifs[i].rx_packets;
            iface->tx_bytes = vifs[i].tx_bytes;
            iface->tx_packets = vifs[i].tx_packets;
        }
        return before + n;
    }
    return before;
}

int net_iface_snapshot(struct net_iface_stats *out, int max) {
    return net_iface_snapshot_(current_net_ns(), out, max, false);
}

int net_iface_snapshot_in(struct net_namespace *ns, struct net_iface_stats *out, int max) {
    return net_iface_snapshot_(ns, out, max, false);
}

int net_iface_snapshot_recent(struct net_iface_stats *out, int max) {
    return net_iface_snapshot_(current_net_ns(), out, max, true);
}

static int net_iface_host_list(struct net_iface_stats *out, int max) {
    struct ifaddrs *addrs;
    if (host_ifaddrs_get(&addrs) != 0)
        return 0;
    // Darwin hands the MTU over in if_data; Linux's rtnl_link_stats has no such
    // field, and reporting 0 for /sys/class/net/<iface>/mtu is a wrong answer
    // rather than a missing one (lo is 65536 there). Ask for it, once, over one
    // socket reused for every interface.
    int mtu_sock = out != NULL ? socket(AF_INET, SOCK_DGRAM, 0) : -1;
    int count = 0;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_addr == NULL || cursor->ifa_addr->sa_family != AF_LINK)
            continue;
        int slot = count++;
        if (out == NULL || slot >= max)
            continue;
        struct net_iface_stats *iface = &out[slot];
        memset(iface, 0, sizeof(*iface));
        snprintf(iface->name, sizeof(iface->name), "%s",
                 cursor->ifa_name != NULL ? cursor->ifa_name : "");
        iface->flags = cursor->ifa_flags;

        const struct if_data *stats = (const struct if_data *) cursor->ifa_data;
        if (stats != NULL) {
            iface->has_stats = true;
            iface->rx_bytes   = stats->ifi_ibytes;
            iface->rx_packets = stats->ifi_ipackets;
            iface->rx_errors  = stats->ifi_ierrors;
            iface->rx_dropped = stats->ifi_iqdrops;
            iface->multicast  = stats->ifi_imcasts;
            iface->tx_bytes   = stats->ifi_obytes;
            iface->tx_packets = stats->ifi_opackets;
            iface->tx_errors  = stats->ifi_oerrors;
            iface->collisions = stats->ifi_collisions;
            // tx_dropped has no counterpart in either shape; Linux's own
            // /proc/net/dev prints it, so report the zero rather than omit it.
#if defined(__APPLE__)
            iface->mtu = stats->ifi_mtu;
#endif
        }
        if (iface->mtu == 0 && mtu_sock >= 0) {
            struct ifreq req;
            memset(&req, 0, sizeof(req));
            snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", iface->name);
            if (ioctl(mtu_sock, SIOCGIFMTU, &req) == 0)
                iface->mtu = (unsigned) req.ifr_mtu;
        }

        // The hardware address, for /sys/class/net/<iface>/address. The link
        // sockaddr differs between the two platforms; everything above this
        // point was already shimmed by name, but this one is a struct shape.
#if defined(__APPLE__)
        const struct sockaddr_dl *dl = (const struct sockaddr_dl *) cursor->ifa_addr;
        iface->index = dl->sdl_index;
        if (dl->sdl_alen == sizeof(iface->mac)) {
            memcpy(iface->mac, LLADDR(dl), sizeof(iface->mac));
            iface->has_mac = true;
        }
#else
        const struct sockaddr_ll *ll = (const struct sockaddr_ll *) cursor->ifa_addr;
        iface->index = (unsigned) ll->sll_ifindex;
        if (ll->sll_halen == sizeof(iface->mac)) {
            memcpy(iface->mac, ll->sll_addr, sizeof(iface->mac));
            iface->has_mac = true;
        }
#endif
    }
    if (mtu_sock >= 0)
        close(mtu_sock);
    freeifaddrs(addrs);
    return count;
}

// The host's list, and the last one taken, which a question about WHICH
// interfaces exist may reuse for NET_IFACE_RECENT_NS (net_iface_snapshot_recent).
//
// One read of one counter used to take a dozen: fs/path.c resolves
// /sys/class/net/<iface>/statistics/rx_bytes once per prefix and again to open
// it, every resolution finds the interface by name, and stat looks it up once
// more. That is a getifaddrs apiece, which walks every host interface -- 1.8 ms
// a counter on an M-series Mac with 33 of them, and btop reads two counters per
// interface each second: a whole core while its net box was shown (Alpine 3.24
// arm64, 2026-10-26). Ten milliseconds covers one read's resolutions and a
// whole btop update's; an interface that comes or goes is that late at most.
//
// The COUNTERS are never reused. A program that reads them, sends a megabyte
// over loopback and reads them again must see it move (proc_field_layout
// does, and failed on a cache that served the values too), so a read of
// /proc/net/dev or of a counter file takes a fresh list -- which then serves
// the resolutions that follow.
#define NET_IFACE_RECENT_NS 10000000ull
static lock_t net_iface_cache_lock = LOCK_INITIALIZER_NAMED("net_iface_cache");
static struct net_iface_stats net_iface_cache[PROC_NET_DEV_MAX_IFACES];
static int net_iface_cache_count;
static uint64_t net_iface_cache_stamp;
static bool net_iface_cache_valid;

static int net_iface_host_snapshot(struct net_iface_stats *out, int max, bool recent) {
    struct timespec ts = timespec_now(CLOCK_MONOTONIC);
    uint64_t now = (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
    lock(&net_iface_cache_lock, 0);
    if (!recent || !net_iface_cache_valid ||
            now - net_iface_cache_stamp >= NET_IFACE_RECENT_NS) {
        net_iface_cache_count = net_iface_host_list(net_iface_cache, PROC_NET_DEV_MAX_IFACES);
        // Only the first PROC_NET_DEV_MAX_IFACES are kept, so only they exist.
        if (net_iface_cache_count > PROC_NET_DEV_MAX_IFACES)
            net_iface_cache_count = PROC_NET_DEV_MAX_IFACES;
        net_iface_cache_stamp = now;
        net_iface_cache_valid = true;
    }
    int count = net_iface_cache_count;
    if (out != NULL && max > 0)
        memcpy(out, net_iface_cache, (size_t) (count < max ? count : max) * sizeof(*out));
    unlock(&net_iface_cache_lock);
    return count;
}

// Partially cribbed from https://github.com/ish-app/ish/pull/315/commits/4a3d96b4ed81470216534d299b921ba3c09ba03f#diff-8c3246e6b14ecb993cb4bf40b3d502a201566f225e339aa09cff57871f0d6351

#pragma mark - /proc/net

// Every file here is about one network: that of the process whose directory it
// is in, which /proc/net makes the reader's.
//
// The network of the task an entry names, a reference. False when it has none
// any more.
static bool entry_net_ns(struct proc_entry *entry, struct net_namespace **ns) {
    *ns = NULL;
    if (entry->net_held) {
        *ns = net_ns_retain(entry->net_ns);
        return true;
    }
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return false;
    // Not a plain lock: see task_lock_unless_exiting. (Another thread of a
    // process whose first one has ended is asked by its own number.)
    bool ok = !task->exiting && task_lock_unless_exiting(task);
    if (ok) {
        *ns = net_ns_retain(task->net_ns);
        unlock(&task->general_lock);
    }
    proc_put_task(task);
    return ok;
}

void proc_net_hold(struct proc_entry *entry) {
    if (entry->meta->parent != NULL && entry->meta->parent->children == &proc_net_children)
        entry->net_held = entry_net_ns(entry, &entry->net_ns);
}

#define NET_FILE(show_in) \
    static int show_in##_file(struct proc_entry *entry, struct proc_data *buf) { \
        struct net_namespace *ns; \
        if (!entry_net_ns(entry, &ns)) \
            return _EINVAL; \
        int err = show_in(ns, buf); \
        net_ns_release(ns); \
        return err; \
    }

/*
 00000000000000000000000000000001 01 80 10 80       lo
 */
// The IPv6 addresses of a namespace's own links.
static void net_show_vif_inet6(struct net_namespace *net_ns, struct proc_data *buf) {
    {
        struct net_vif_info vifs[PROC_NET_DEV_MAX_IFACES];
        int n = net_vif_list(net_ns, vifs, PROC_NET_DEV_MAX_IFACES);
        for (int i = 0; i < n && i < PROC_NET_DEV_MAX_IFACES; i++) {
            for (int j = 0; j < vifs[i].n_addrs; j++) {
                const struct net_vif_addr *a = &vifs[i].addrs[j];
                if (!a->v6)
                    continue;
                char hex[33];
                for (int k = 0; k < 16; k++)
                    snprintf(hex + k * 2, 3, "%02x", a->addr[k]);
                uint8_t scope = a->addr[0] == 0xfe && (a->addr[1] & 0xc0) == 0x80 ? 0x20 : 0x00;
                proc_printf(buf, "%s %02x %02x %02x 80 %8s\n", hex, vifs[i].index, a->prefix, scope, vifs[i].name);
            }
        }
    }
}

static int net_show_if_inet6(struct net_namespace *net_ns, struct proc_data *buf) {
    // A private network namespace: its loopback's ::1, once it has it.
    if (net_ns != NULL) {
        if (atomic_load(&net_ns->lo_addr6))
            proc_printf(buf, "00000000000000000000000000000001 01 80 10 80       lo\n");
        net_show_vif_inet6(net_ns, buf);
        return 0;
    }
    struct ifaddrs *addrs;
    bool success = (host_ifaddrs_get(&addrs) == 0);
    if (success) {
        for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
            if (cursor->ifa_name == NULL || cursor->ifa_addr == NULL)
                continue;
            if (cursor->ifa_addr->sa_family != AF_INET6)
                continue;
            const struct in6_addr *addr6 = &((const struct sockaddr_in6 *) cursor->ifa_addr)->sin6_addr;

            uint8_t prefix_len = 128;
            if (cursor->ifa_netmask != NULL && cursor->ifa_netmask->sa_family == AF_INET6) {
                const uint8_t *mask_bytes = (const uint8_t *) &((const struct sockaddr_in6 *) cursor->ifa_netmask)->sin6_addr;
                prefix_len = 0;
                for (int i = 0; i < 16; i++)
                    prefix_len += (uint8_t) __builtin_popcount(mask_bytes[i]);
            }

            // Scope classification matches the byte ranges iSH already uses
            // for IPv4/IPv6 route scope elsewhere (see netlink_addr_is_link_local
            // in fs/sock/rtnetlink.c): fe80::/10 link-local, fec0::/10 (deprecated)
            // site-local, ::1 host-local, everything else global. These are the
            // nibble-shifted values real /proc/net/if_inet6 emits (not the raw
            // IPV6_ADDR_SCOPE_* route constants), matching the sample above.
            uint8_t scope;
            static const uint8_t loopback_bytes[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
            if (memcmp(addr6->s6_addr, loopback_bytes, 16) == 0)
                scope = 0x10;
            else if (addr6->s6_addr[0] == 0xfe && (addr6->s6_addr[1] & 0xc0) == 0x80)
                scope = 0x20;
            else if (addr6->s6_addr[0] == 0xfe && (addr6->s6_addr[1] & 0xc0) == 0xc0)
                scope = 0x40;
            else
                scope = 0x00;

            unsigned ifindex = host_ifindex_by_name(cursor->ifa_name);

            char addr_hex[33];
            for (int i = 0; i < 16; i++)
                snprintf(addr_hex + i * 2, 3, "%02x", addr6->s6_addr[i]);

            proc_printf(buf, "%s %02x %02x %02x 80       %s\n",
                    addr_hex, ifindex, prefix_len, scope, cursor->ifa_name);
        }
        freeifaddrs(addrs);
    }

    net_show_vif_inet6(NULL, buf);
    return 0;
}

NET_FILE(net_show_if_inet6)

// The socket tables below all list the same thing -- every socket some
// process has open -- so they share one walk with sock_diag (ss), and take
// each socket's inode number and owner from the same two accessors. See
// sock_snapshot_collect, sock_inode and sock_uid in fs/sock/netlink.c.

// An address word as Linux prints one: a __be32 exactly as it sits in memory,
// read as a machine word and printed %08X. Every architecture a guest can be
// is little-endian, so 127.0.0.1 -- bytes 7f 00 00 01 -- reads as 0x0100007F,
// and "0100007F" is the spelling every reader decodes: lsof and netstat put
// the parsed word straight back into an in_addr. This printed the address in
// HOST order (ntohl) instead, 7F000001, which each of them then read back as
// 1.0.0.127. IPv6 is four such words (s6_addr32[0..3]), so ::1 prints as
// 00000000000000000000000001000000. Built from the bytes, so the host's own
// byte order cannot leak in either.
static uint32_t proc_net_addr_word(const uint8_t *bytes) {
    return (uint32_t) bytes[0] | (uint32_t) bytes[1] << 8 |
        (uint32_t) bytes[2] << 16 | (uint32_t) bytes[3] << 24;
}

// Fills words[0..3] and *port from a host sockaddr of the family asked for;
// false for any other. IPv4 uses words[0] alone.
static bool proc_net_addr(const struct sockaddr_storage *addr, bool v6,
        uint32_t words[4], uint16_t *port) {
    if (v6) {
        if (addr->ss_family != AF_INET6)
            return false;
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) addr;
        for (int i = 0; i < 4; i++)
            words[i] = proc_net_addr_word(&in6->sin6_addr.s6_addr[i * 4]);
        *port = ntohs(in6->sin6_port);
    } else {
        if (addr->ss_family != AF_INET)
            return false;
        const struct sockaddr_in *in = (const struct sockaddr_in *) addr;
        words[0] = proc_net_addr_word((const uint8_t *) &in->sin_addr.s_addr);
        *port = ntohs(in->sin_port);
    }
    return true;
}

// Linux pads each line of the two IPv4 files, header included, with spaces to
// a fixed width before the newline (seq_setwidth + seq_pad): 149 columns for
// tcp (TMPSZ - 1 in net/ipv4/tcp_ipv4.c), 127 for udp. The IPv6 files are not
// padded. Measured on 6.12: every line of /proc/net/tcp is 150 bytes.
#define PROC_NET_TCP4_WIDTH 149
#define PROC_NET_UDP4_WIDTH 127

// UDP's other two tables, and those of the sockets that speak ICMP: "raw" ones,
// and the datagram ones ping uses without privilege. Each has a protocol where
// UDP has a port, or the identifier it pings with.
#define PROTO_ICMP_ 1
#define PROTO_UDP_ 17
#define PROTO_ICMPV6_ 58
#define PROTO_UDPLITE_ 136

static int net_show_inet_sockets(struct net_namespace *ns, struct proc_data *buf, int domain, int type, int protocol) {
    struct sock_snapshot sockets = {};
    int err = sock_snapshot_collect_in(&sockets, ns, domain, type);
    if (err < 0) {
        sock_snapshot_release(&sockets);
        return err;
    }
    bool v6 = domain == AF_INET6_;
    bool tcp = type == SOCK_STREAM_, raw = type == SOCK_RAW_;
    bool ping = type == SOCK_DGRAM_ && (protocol == PROTO_ICMP_ || protocol == PROTO_ICMPV6_);
    int width = v6 || raw ? 0 : tcp ? PROC_NET_TCP4_WIDTH : PROC_NET_UDP4_WIDTH;

    // The header is how a reader decides the FORMAT, so the v6 files need the
    // v6 one -- `remote_address' rather than `rem_address', and address columns
    // wide enough for 128 bits. Emitting the v4 header for all four files made
    // lsof refuse both v6 tables outright:
    //
    //     lsof: WARNING: unsupported format: /proc/net/tcp6
    //     lsof: WARNING: unsupported format: /proc/net/udp6
    //
    // Taken verbatim from the kernel rather than from memory: tcp4_seq_show,
    // udp4_seq_show (whose `sl' is indented one more, for its %5d bucket
    // column), tcp6_seq_show, and IPV6_SEQ_DGRAM_HEADER in
    // include/net/transp_v6.h. The datagram headers add the three trailing
    // columns their rows carry.
    const char *header;
    if (!v6)
        header = tcp
            ? "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
              "   uid  timeout inode"
            : "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
              "   uid  timeout inode ref pointer drops";
    else
        header = tcp
            ? "  sl  local_address                         remote_address                        "
              "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
            : "  sl  local_address                         remote_address                        "
              "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops";
    if (!v6 && (raw || ping))
        header++; // (these two are not indented)
    proc_printf(buf, "%-*s\n", width, header);

    unsigned row = 0;
    for (unsigned i = 0; i < sockets.count; i++) {
        struct fd *fd = sockets.fds[i];
        if (type == SOCK_DGRAM_ && (fd->socket.protocol != 0 ? fd->socket.protocol : PROTO_UDP_) != protocol)
            continue;
        struct sockaddr_storage local, peer;
        bool has_peer;
        if (!sock_inet_names(fd, &local, &peer, &has_peer))
            continue;
        uint32_t local_addr[4] = {};
        uint32_t peer_addr[4] = {};
        uint16_t local_port = 0;
        uint16_t peer_port = 0;
        if (!proc_net_addr(&local, v6, local_addr, &local_port))
            continue;
        has_peer = has_peer && proc_net_addr(&peer, v6, peer_addr, &peer_port);
        int state = tcp ? sock_tcp_state(fd) : (has_peer ? 0x01 : 0x07);

        if (raw)
            local_port = (uint16_t) (fd->socket.protocol & 0xff);
        else if (!ping && !sock_inet_is_listed(type, state, (const struct sockaddr *) &local))
            continue;

        char line[256];
        int n;
        char addrs[160];
        if (v6)
            snprintf(addrs, sizeof(addrs), "%08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X",
                    local_addr[0], local_addr[1], local_addr[2], local_addr[3], local_port,
                    peer_addr[0], peer_addr[1], peer_addr[2], peer_addr[3], peer_port);
        else
            snprintf(addrs, sizeof(addrs), "%08X:%04X %08X:%04X",
                    local_addr[0], local_port, peer_addr[0], peer_port);
        // What follows the inode differs: TCP's refcount, socket pointer, rto,
        // ato, quick/pingpong, cwnd and ssthresh against UDP's refcount,
        // pointer and drop count. The pointer is %pK, which prints as zeros to
        // a reader without CAP_SYSLOG.
        if (tcp)
            n = snprintf(line, sizeof(line), "%4u: %s %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu "
                    "%d %016x %lu %lu %u %u %d",
                    row, addrs, state, 0, sock_recv_queue(fd), 0, 0ul, 0, (unsigned) sock_uid(fd),
                    0, sock_inode(fd), 1, 0, 100ul, 0ul, 0, 10, state == 0x0A ? 0 : -1);
        else
            n = snprintf(line, sizeof(line), "%5u: %s %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu "
                    "%d %016x %u",
                    row, addrs, state, 0, sock_recv_queue(fd), 0, 0ul, 0, (unsigned) sock_uid(fd),
                    0, sock_inode(fd), 2, 0, 0);
        if (n < 0 || (size_t) n >= sizeof(line))
            continue;
        proc_printf(buf, "%-*s\n", width, line);
        row++;
    }
    sock_snapshot_release(&sockets);
    return 0;
}

#define NET_SOCKETS_FILE(name, domain, type, protocol) \
    static int name(struct net_namespace *ns, struct proc_data *buf) { \
        return net_show_inet_sockets(ns, buf, domain, type, protocol); \
    } \
    NET_FILE(name)
NET_SOCKETS_FILE(net_show_tcp, AF_INET_, SOCK_STREAM_, 0)
NET_SOCKETS_FILE(net_show_tcp6, AF_INET6_, SOCK_STREAM_, 0)
NET_SOCKETS_FILE(net_show_udp, AF_INET_, SOCK_DGRAM_, PROTO_UDP_)
NET_SOCKETS_FILE(net_show_udp6, AF_INET6_, SOCK_DGRAM_, PROTO_UDP_)
NET_SOCKETS_FILE(net_show_udplite, AF_INET_, SOCK_DGRAM_, PROTO_UDPLITE_)
NET_SOCKETS_FILE(net_show_udplite6, AF_INET6_, SOCK_DGRAM_, PROTO_UDPLITE_)
NET_SOCKETS_FILE(net_show_icmp, AF_INET_, SOCK_DGRAM_, PROTO_ICMP_)
NET_SOCKETS_FILE(net_show_icmp6, AF_INET6_, SOCK_DGRAM_, PROTO_ICMPV6_)
NET_SOCKETS_FILE(net_show_raw, AF_INET_, SOCK_RAW_, 0)
NET_SOCKETS_FILE(net_show_raw6, AF_INET6_, SOCK_RAW_, 0)

static int net_show_unix(struct net_namespace *ns, struct proc_data *buf) {
    struct sock_snapshot sockets = {};
    int err = sock_snapshot_collect_in(&sockets, ns, AF_LOCAL_, -1);
    if (err < 0) {
        sock_snapshot_release(&sockets);
        return err;
    }

    proc_printf(buf, "Num       RefCount Protocol Flags    Type St Inode Path\n");
    for (unsigned i = 0; i < sockets.count; i++) {
        struct fd *fd = sockets.fds[i];
        unsigned type = fd->socket.type & 0xf;
        unsigned st = 1;
        unsigned flags = 0;
        // __SO_ACCEPTCON for a listener, from listen()'s own record: asking
        // the host for SO_ACCEPTCONN fails on Darwin, which has none, so no
        // listener was ever flagged and lsof called each one UNCONNECTED.
        if (fd->socket.listening) {
            flags |= 0x00010000;
            st = 1;
        } else if (fd->socket.unix_peer != NULL) {
            st = 3;
        }

        char path[sizeof(fd->socket.unix_name) * 2 + 2];
        path[0] = '\0';
        if (fd->socket.unix_name_len != 0) {
            if (fd->socket.unix_name[0] == '\0') {
                path[0] = '@';
                size_t copy_len = fd->socket.unix_name_len - 1;
                if (copy_len > sizeof(path) - 2)
                    copy_len = sizeof(path) - 2;
                memcpy(path + 1, fd->socket.unix_name + 1, copy_len);
                path[copy_len + 1] = '\0';
            } else {
                size_t copy_len = fd->socket.unix_name_len;
                if (copy_len > sizeof(path) - 1)
                    copy_len = sizeof(path) - 1;
                memcpy(path, fd->socket.unix_name, copy_len);
                path[copy_len] = '\0';
            }
        }

        // unix_seq_show's "%pK: %08X %08X %08X %04X %02X %5lu".
        proc_printf(buf, "%016x: %08X %08X %08X %04X %02X %5lu",
                0, st == 3 ? 3u : 2u, 0u, flags, type, st, sock_inode(fd));
        if (path[0] != '\0')
            proc_printf(buf, " %s", path);
        proc_printf(buf, "\n");
    }
    sock_snapshot_release(&sockets);
    return 0;
}

NET_FILE(net_show_unix)

static int net_show_packet(struct net_namespace *ns, struct proc_data *buf) {
    struct sock_snapshot sockets = {};
    int err = sock_snapshot_collect_in(&sockets, ns, PF_PACKET_, -1);
    proc_printf(buf, "%-16s RefCnt Type Proto  Iface R Rmem   User   Inode\n", "sk");
    for (unsigned i = 0; i < sockets.count && err >= 0; i++) {
        struct fd *fd = sockets.fds[i];
        uint16_t protocol;
        int ifindex;
        bool running;
        packet_told(fd, &protocol, &ifindex, &running);
        proc_printf(buf, "%016x %-6d %-4d %04x   %-5d %1d %-6u %-6u %-6lu\n", 0, 3, fd->socket.type, protocol, ifindex, running, 0u,
                sock_uid(fd), sock_inode(fd));
    }
    sock_snapshot_release(&sockets);
    return err < 0 ? err : 0;
}

NET_FILE(net_show_packet)

// One line, padded as fib_route_seq_show pads it.
static void net_print_route(struct proc_data *buf, const char *name, uint32_t destination, uint32_t gateway,
        unsigned flags, uint32_t mask, unsigned mtu, unsigned metric, unsigned window, unsigned irtt) {
    char line[160];
    snprintf(line, sizeof(line), "%s\t%08X\t%08X\t%04X\t%d\t%u\t%d\t%08X\t%d\t%u\t%u",
            name, destination, gateway, flags, 0, 0u, (int) metric, mask, (int) mtu, window, irtt);
    proc_printf(buf, "%-127s\n", line);
}

static int net_show_route(struct net_namespace *net_ns, struct proc_data *buf) {
    proc_printf(buf, "%-127s\n",
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT");
    struct host_route_table routes = {};
    // A namespace's own links have routes, and a private one has no others (the
    // loopback's own are in the local table, which this never shows). It is the
    // main table alone.
    {
        int n;
        struct net_vif_route *vroutes = net_vif_routes(net_ns, &n);
        for (int i = 0; i < n; i++) {
            const struct net_vif_route *r = &vroutes[i];
            struct net_vif_info vif;
            if (r->v6 || r->table != NET_VIF_TABLE_MAIN || net_vif_get(net_ns, r->oif, NULL, &vif) != 0)
                continue;
            uint32_t dst, gateway = 0, mask = r->prefix == 0 ? 0 : htonl(0xffffffffu << (32 - r->prefix));
            memcpy(&dst, r->dst, 4);
            if (r->has_gateway)
                memcpy(&gateway, r->gateway, 4);
            unsigned flags = 0x1 | (r->has_gateway ? 0x2 : 0);     // RTF_UP, RTF_GATEWAY
            net_print_route(buf, vif.name, dst, gateway, flags, mask,
                    // (The MTU column has been the advertised MSS for thirty years.)
                    r->metrics.value[NET_VIF_RTAX_ADVMSS] != 0 ? r->metrics.value[NET_VIF_RTAX_ADVMSS] + 40 : 0, r->metric,
                    r->metrics.value[NET_VIF_RTAX_WINDOW], r->metrics.value[NET_VIF_RTAX_RTT] >> 3);
        }
        free(vroutes);
    }
    if (net_ns == NULL && host_route_table_collect(&routes) == 0) {
        for (size_t i = 0; i < routes.count; i++) {
            const struct host_route_entry *route = &routes.entries[i];
            net_print_route(buf, route->ifname, route->destination_be, route->gateway_be,
                    route->proc_flags, route->mask_be, route->mtu, 0, 0, 0);
        }
        host_route_table_free(&routes);
    }
    return 0;
}

NET_FILE(net_show_route)

static int net_show_dev(struct net_namespace *ns, struct proc_data *buf) {
    proc_printf(buf, "Inter-|   Receive                            "
                 "                    |  Transmit\n"
                 " face |bytes    packets errs drop fifo frame "
                 "compressed multicast|bytes    packets errs "
                 "drop fifo colls carrier compressed\n");

    // The same snapshot /sys/class/net is built from, so the two cannot
    // disagree about which interfaces exist or what their counters say.
    struct net_iface_stats ifaces[PROC_NET_DEV_MAX_IFACES];
    int count = net_iface_snapshot_in(ns, ifaces, PROC_NET_DEV_MAX_IFACES);
    if (count > PROC_NET_DEV_MAX_IFACES)
        count = PROC_NET_DEV_MAX_IFACES;

    for (int i = 0; i < count; i++) {
        const struct net_iface_stats *iface = &ifaces[i];
        /* Linux's dev_seq_printf_stats() always emits a literal space after the
           name colon ("%6s: %7llu ..."), which guarantees a separator even when
           rx_bytes is 8+ digits. Without it, busybox/net-tools ifconfig's
           whitespace tokenizer glues the byte count onto the interface name
           (e.g. "lo0:3020696576"), so the parsed name is wrong/empty and the
           follow-up SIOCGIFFLAGS lookup fails with ENODEV -> "Device not found".

           Sixteen conversions take sixteen arguments: eight receive columns then
           eight transmit ones. Linux sums four of its own counters into the
           single "frame" column and four more into "carrier"; neither platform's
           getifaddrs has an equivalent, so both are reported as zero. Giving each
           half of those sums an argument of its own is what once shifted every
           transmit column one place left. */
        proc_printf(buf, "%6s: %7llu %7llu %4llu %4llu %4llu %5llu %10llu %9llu "
                         "%8llu %7llu %4llu %4llu %4llu %5llu %7llu %10llu\n",
                     iface->name,
                     (unsigned long long) iface->rx_bytes,
                     (unsigned long long) iface->rx_packets,
                     (unsigned long long) iface->rx_errors,
                     (unsigned long long) iface->rx_dropped,
                     0ULL,                                  // rx_fifo_errors
                     0ULL,                                  // frame
                     0ULL,                                  // rx_compressed
                     (unsigned long long) iface->multicast,
                     (unsigned long long) iface->tx_bytes,
                     (unsigned long long) iface->tx_packets,
                     (unsigned long long) iface->tx_errors,
                     (unsigned long long) iface->tx_dropped,
                     0ULL,                                  // tx_fifo_errors
                     (unsigned long long) iface->collisions,
                     0ULL,                                  // carrier
                     0ULL);                                 // tx_compressed
    }
    return 0;
}

NET_FILE(net_show_dev)

// fs/proc/net_tables.c
NET_FILE(net_show_arp)
NET_FILE(net_show_dev_mcast)
NET_FILE(net_show_fib_trie)
NET_FILE(net_show_flowlabel)
NET_FILE(net_show_igmp)
NET_FILE(net_show_igmp6)
NET_FILE(net_show_ipv6_route)
NET_FILE(net_show_netlink)
NET_FILE(net_show_netstat)
NET_FILE(net_show_nothing)
NET_FILE(net_show_psched)
NET_FILE(net_show_snmp)
NET_FILE(net_show_snmp6)
NET_FILE(net_show_sockstat)
NET_FILE(net_show_sockstat6)
NET_FILE(net_show_softnet_stat)

// dev_snmp6 has a file for each interface.
static void net_dev_snmp6_getname(struct proc_entry *entry, char *buf) {
    strcpy(buf, entry->name);
}

static int net_dev_snmp6_show(struct proc_entry *entry, struct proc_data *buf) {
    net_show_dev_snmp6(entry->fd, buf);
    return 0;
}

static struct proc_dir_entry net_dev_snmp6_file = {NULL, S_IFREG, .getname = net_dev_snmp6_getname,
    .show = net_dev_snmp6_show, .of_root = true};

static bool net_dev_snmp6_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    struct net_namespace *ns;
    if (*index >= PROC_NET_DEV_MAX_IFACES || !entry_net_ns(entry, &ns))
        return false;
    struct net_iface_stats ifaces[PROC_NET_DEV_MAX_IFACES];
    unsigned long count = (unsigned long) net_iface_snapshot_in(ns, ifaces, PROC_NET_DEV_MAX_IFACES);
    net_ns_release(ns);
    if (*index >= count)
        return false;
    const struct net_iface_stats *iface = &ifaces[(*index)++];
    *next_entry = (struct proc_entry) {&net_dev_snmp6_file, .pid = entry->pid, .fd = (sdword_t) iface->index,
        .name = strdup(iface->name)};
    return next_entry->name != NULL;
}

static bool net_empty_readdir(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index),
        struct proc_entry *UNUSED(next_entry)) {
    return false;
}

struct proc_children proc_net_children = PROC_CHILDREN({
    {"anycast6", .show = net_show_nothing_file, .of_root = true},
    {"arp", .show = net_show_arp_file, .of_root = true},
    {"dev", .show = net_show_dev_file, .of_root = true},
    {"dev_mcast", .show = net_show_dev_mcast_file, .of_root = true},
    {"dev_snmp6", S_IFDIR, .readdir = net_dev_snmp6_readdir, .of_root = true},
    {"fib_trie", .show = net_show_fib_trie_file, .of_root = true},
    {"icmp", .show = net_show_icmp_file, .of_root = true},
    {"icmp6", .show = net_show_icmp6_file, .of_root = true},
    {"if_inet6", .show = net_show_if_inet6_file, .of_root = true},
    {"igmp", .show = net_show_igmp_file, .of_root = true},
    {"igmp6", .show = net_show_igmp6_file, .of_root = true},
    {"ip6_flowlabel", .show = net_show_flowlabel_file, .of_root = true},
    {"ipv6_route", .show = net_show_ipv6_route_file, .of_root = true},
    {"netfilter", S_IFDIR, .readdir = net_empty_readdir, .of_root = true},
    {"netlink", .show = net_show_netlink_file, .of_root = true},
    {"netstat", .show = net_show_netstat_file, .of_root = true},
    {"packet", .show = net_show_packet_file, .of_root = true},
    {"psched", .show = net_show_psched_file, .of_root = true},
    {"raw", .show = net_show_raw_file, .of_root = true},
    {"raw6", .show = net_show_raw6_file, .of_root = true},
    {"route", .show = net_show_route_file, .of_root = true},
    {"snmp", .show = net_show_snmp_file, .of_root = true},
    {"snmp6", .show = net_show_snmp6_file, .of_root = true},
    {"sockstat", .show = net_show_sockstat_file, .of_root = true},
    {"sockstat6", .show = net_show_sockstat6_file, .of_root = true},
    {"softnet_stat", .show = net_show_softnet_stat_file, .of_root = true},
    {"stat", S_IFDIR, .readdir = net_empty_readdir, .of_root = true},
    {"tcp", .show = net_show_tcp_file, .of_root = true},
    {"tcp6", .show = net_show_tcp6_file, .of_root = true},
    {"udp", .show = net_show_udp_file, .of_root = true},
    {"udp6", .show = net_show_udp6_file, .of_root = true},
    {"udplite", .show = net_show_udplite_file, .of_root = true},
    {"udplite6", .show = net_show_udplite6_file, .of_root = true},
    {"unix", .show = net_show_unix_file, .of_root = true},
});

bool proc_net_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    // Nothing for a process that has ended, whose network went with it.
    if (*index == 0) {
        struct net_namespace *ns;
        if (!entry_net_ns(entry, &ns))
            return false;
        net_ns_release(ns);
    }
    if (*index >= proc_net_children.count)
        return false;
    *next_entry = (struct proc_entry) {&proc_net_children.entries[(*index)++], .pid = entry->pid};
    return true;
}

void proc_net_init(struct proc_dir_entry *net_dir) {
    if (net_dir == NULL)
        return;
    proc_set_children_parent(&proc_net_children, net_dir);
    net_dev_snmp6_file.parent = proc_children_find(&proc_net_children, "dev_snmp6");
}
