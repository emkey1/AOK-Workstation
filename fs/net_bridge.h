#ifndef FS_NET_BRIDGE_H
#define FS_NET_BRIDGE_H

// What can be set on a bridge (fs/net_vif.h) and on a port of one, as rtnetlink
// numbers it and /sys/class/net/NAME/{bridge,brport} names it: one table for both, so
// that they cannot disagree about a setting, its limits or what it starts as.
//
// What a setting does: a port's state, `isolated`, `hairpin_mode` and the three kinds
// of flooding decide where a frame goes, and a port's state and `isolated` who is next
// to whom. The rest is kept and told. There is no spanning tree (every port forwards,
// as Linux's do half a minute after it is turned on), no VLANs and no ageing: who is
// behind a port is known and not learned.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct net_namespace;

// IFLA_BR_* and IFLA_BRPORT_*, those with something to them.
enum {
    NET_BR_FORWARD_DELAY = 1, NET_BR_HELLO_TIME = 2, NET_BR_MAX_AGE = 3, NET_BR_AGEING_TIME = 4,
    NET_BR_STP_STATE = 5, NET_BR_PRIORITY = 6, NET_BR_VLAN_FILTERING = 7, NET_BR_VLAN_PROTOCOL = 8,
    NET_BR_GROUP_FWD_MASK = 9, NET_BR_ROOT_ID = 10, NET_BR_BRIDGE_ID = 11, NET_BR_GROUP_ADDR = 20,
    NET_BR_FDB_FLUSH = 21, NET_BR_MCAST_ROUTER = 22, NET_BR_MCAST_HASH_ELASTICITY = 26,
    NET_BR_MCAST_QUERY_INTVL = 33, NET_BR_MCAST_STARTUP_QUERY_INTVL = 35, NET_BR_VLAN_DEFAULT_PVID = 39,
    NET_BR_VLAN_STATS_PER_PORT = 45, NET_BR_MULTI_BOOLOPT = 46,
    NET_BR_OPTIONS = 50,
    NET_BRPORT_STATE = 1, NET_BRPORT_PRIORITY = 2, NET_BRPORT_COST = 3, NET_BRPORT_MODE = 4,
    NET_BRPORT_UNICAST_FLOOD = 9, NET_BRPORT_ROOT_ID = 13, NET_BRPORT_BRIDGE_ID = 14,
    NET_BRPORT_DESIGNATED_PORT = 15, NET_BRPORT_ID = 17, NET_BRPORT_NO = 18, NET_BRPORT_FLUSH = 24,
    NET_BRPORT_MCAST_FLOOD = 27, NET_BRPORT_BCAST_FLOOD = 30, NET_BRPORT_GROUP_FWD_MASK = 31,
    NET_BRPORT_ISOLATED = 33,
    NET_BRPORT_OPTIONS = 45,
};
#define NET_BRPORT_DISABLED 0
#define NET_BRPORT_FORWARDING 3

// Each by its number. An address or an ID is the number its bytes make, first byte
// highest.
struct net_bridge_conf {
    uint64_t of[NET_BR_OPTIONS];
};
struct net_bridge_port_conf {
    uint64_t of[NET_BRPORT_OPTIONS];
};

enum net_bridge_as {
    NET_BRIDGE_NUMBER,
    NET_BRIDGE_FLAG,        // any number but 0 is 1
    NET_BRIDGE_HEX,         // "0x%x" in its file
    NET_BRIDGE_HEX4,        // "0x%04x"
    NET_BRIDGE_BE16,        // that, and the other way round in a message
    NET_BRIDGE_MAC,
    NET_BRIDGE_ID,          // a priority, then an address
    NET_BRIDGE_NOTHING,     // a file that says nothing
};
struct net_bridge_option {
    uint8_t number;         // 0: in a file only
    uint8_t size;           // in a message. 0: not in one
    uint8_t as;             // enum net_bridge_as
    uint8_t bits;           // of its file: 4 to read, 2 to write
    bool set;               // a message can
    const char *file;       // NULL: in no file
    uint64_t initial, min, max;
};
// In the order a message has them; `count` of them.
const struct net_bridge_option *net_bridge_options(bool port, int *count);
// The nth of those that have a file, or NULL.
const struct net_bridge_option *net_bridge_file(bool port, int nth);

void net_bridge_conf_init(struct net_bridge_conf *conf);
void net_bridge_port_conf_init(struct net_bridge_port_conf *conf, bool fast);
// May it be set so? 0, and *value as it is then kept; or what Linux says to it.
// `ports`: the bridge has some.
int net_bridge_check(const struct net_bridge_conf *conf, int number, uint64_t *value, bool ports);
int net_bridge_port_check(const struct net_bridge_conf *bridge, int number, uint64_t *value, bool running);

// A setting as its file says it, and the other way round (EINVAL for no number).
size_t net_bridge_show(const struct net_bridge_option *option, const uint64_t *of, char *buf, size_t size);
int net_bridge_read(const struct net_bridge_option *option, const char *text, uint64_t *value);

// What a link is, of these: a bridge, a port, or neither.
struct net_bridge_state {
    bool is_bridge, is_port;
    int bridge;             // whose port it is
    struct net_bridge_conf conf;
    struct net_bridge_port_conf port;
};
// (fs/net_vif.c) 0 or _ENODEV; EOPNOTSUPP for a setting of what the link is not.
int net_vif_bridge_state(struct net_namespace *ns, int index, struct net_bridge_state *out);
// One after another, until one is refused: what came before it stays.
struct net_bridge_setting {
    int number;
    uint64_t value;
};
int net_vif_bridge_set(struct net_namespace *ns, int index, bool port, const struct net_bridge_setting *set, int count);

// Who is behind a bridge's ports: struct __fdb_entry, near enough.
struct net_bridge_neighbour {
    uint8_t mac[6];
    bool own;               // the port's own address, or the bridge's
    int link;               // the port, or the bridge
    int bridge;
    uint16_t port_no;
};
// Of one bridge or (0) of all; into `out`, up to `max`. How many there are.
int net_vif_bridge_neighbours(struct net_namespace *ns, int bridge, struct net_bridge_neighbour *out, int max);

#endif
