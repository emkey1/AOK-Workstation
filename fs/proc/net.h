#include <stdint.h>

// One network interface, as both /proc/net/dev and /sys/class/net describe it.
//
// Shared deliberately. These two files have to agree about which interfaces
// exist and what their counters say, and the way to guarantee that is one
// source rather than two readers of getifaddrs() -- the same lesson
// /proc/diskstats and /proc/mounts taught by disagreeing about a device name
// until 2026-08-19.
#define NET_IFACE_NAME_MAX 32
struct net_iface_stats {
    char name[NET_IFACE_NAME_MAX];
    uint64_t rx_bytes, rx_packets, rx_errors, rx_dropped, multicast;
    uint64_t tx_bytes, tx_packets, tx_errors, tx_dropped, collisions;
    uint64_t mtu;
    unsigned int index;
    unsigned int peer_index; // a veth's other end, or 0
    unsigned int master_index;  // the bridge it is a port of, or 0
    bool bridge;            // it is one
    unsigned int flags;     // IFF_* as the host reports them
    unsigned char mac[6];
    bool has_mac;
    bool has_stats;         // false when the host gave no counters for it
    bool no_ether;          // a tun, which has no hardware address
    unsigned qlen;          // 0: the usual 1000
    // A tun's or tap's (fs/tun.h): what its program chose, 0 for any other.
    unsigned tun_flags;
    unsigned tun_owner, tun_group;
};

// Snapshot every interface. Fills at most `max` entries into `out` (which may
// be NULL to count only) and returns the total number of interfaces, which can
// exceed `max` -- though never 64, the most a host's list is kept to.
int net_iface_snapshot(struct net_iface_stats *out, int max);
// The same for the interfaces of `ns` instead of the caller's network.
struct net_namespace;
int net_iface_snapshot_in(struct net_namespace *ns, struct net_iface_stats *out, int max);
// The same, but it may be the last snapshot taken if that is a few milliseconds
// old: for which interfaces exist and in what order, never for their counters.
// See NET_IFACE_RECENT_NS in fs/proc/net.c.
int net_iface_snapshot_recent(struct net_iface_stats *out, int max);

// The tables of fs/proc/net_tables.c, each about the network `ns`.
struct proc_data;
int net_show_arp(struct net_namespace *ns, struct proc_data *buf);
int net_show_dev_mcast(struct net_namespace *ns, struct proc_data *buf);
int net_show_fib_trie(struct net_namespace *ns, struct proc_data *buf);
int net_show_flowlabel(struct net_namespace *ns, struct proc_data *buf);
int net_show_igmp(struct net_namespace *ns, struct proc_data *buf);
int net_show_igmp6(struct net_namespace *ns, struct proc_data *buf);
int net_show_ipv6_route(struct net_namespace *ns, struct proc_data *buf);
int net_show_netlink(struct net_namespace *ns, struct proc_data *buf);
int net_show_netstat(struct net_namespace *ns, struct proc_data *buf);
int net_show_nothing(struct net_namespace *ns, struct proc_data *buf);
int net_show_psched(struct net_namespace *ns, struct proc_data *buf);
int net_show_snmp(struct net_namespace *ns, struct proc_data *buf);
int net_show_snmp6(struct net_namespace *ns, struct proc_data *buf);
int net_show_sockstat(struct net_namespace *ns, struct proc_data *buf);
int net_show_sockstat6(struct net_namespace *ns, struct proc_data *buf);
int net_show_softnet_stat(struct net_namespace *ns, struct proc_data *buf);
void net_show_dev_snmp6(int ifindex, struct proc_data *buf);
