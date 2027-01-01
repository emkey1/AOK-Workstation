#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/errno.h"
#include "fs/net_bridge.h"

// What Linux 6.12 lists of a bridge and of a port, in its order, with what each is at
// first. A time is in hundredths of a second.
#define ANY 0, UINT32_MAX
#define RO 4, false
#define RW 6, true
#define WO 2, true
static const struct net_bridge_option bridge_options[] = {
    {16, 8, NET_BRIDGE_NUMBER, RO, "hello_timer", 0, ANY},
    {17, 8, NET_BRIDGE_NUMBER, RO, "tcn_timer", 0, ANY},
    {18, 8, NET_BRIDGE_NUMBER, RO, "topology_change_timer", 0, ANY},
    {19, 8, NET_BRIDGE_NUMBER, RO, "gc_timer", 0, ANY},
    {NET_BR_FORWARD_DELAY, 4, NET_BRIDGE_NUMBER, RW, "forward_delay", 1500, ANY},
    {NET_BR_HELLO_TIME, 4, NET_BRIDGE_NUMBER, RW, "hello_time", 200, 100, 1000},
    {NET_BR_MAX_AGE, 4, NET_BRIDGE_NUMBER, RW, "max_age", 2000, 600, 4000},
    {NET_BR_AGEING_TIME, 4, NET_BRIDGE_NUMBER, RW, "ageing_time", 30000, ANY},
    {NET_BR_STP_STATE, 4, NET_BRIDGE_FLAG, RW, "stp_state", 0, ANY},
    {NET_BR_PRIORITY, 2, NET_BRIDGE_NUMBER, RW, "priority", 32768, ANY},
    {NET_BR_VLAN_FILTERING, 1, NET_BRIDGE_FLAG, RW, "vlan_filtering", 0, ANY},
    {NET_BR_GROUP_FWD_MASK, 2, NET_BRIDGE_HEX, RW, "group_fwd_mask", 0, ANY},
    {NET_BR_BRIDGE_ID, 8, NET_BRIDGE_ID, RO, "bridge_id", 0, ANY},
    {NET_BR_ROOT_ID, 8, NET_BRIDGE_ID, RO, "root_id", 0, ANY},
    {12, 2, NET_BRIDGE_NUMBER, RO, "root_port", 0, ANY},
    {13, 4, NET_BRIDGE_NUMBER, RO, "root_path_cost", 0, ANY},
    {14, 1, NET_BRIDGE_NUMBER, RO, "topology_change", 0, ANY},
    {15, 1, NET_BRIDGE_NUMBER, RO, "topology_change_detected", 0, ANY},
    {NET_BR_GROUP_ADDR, 6, NET_BRIDGE_MAC, RW, "group_addr", 0x0180c2000000, ANY},
    // (Bit 0 has a file, and the two above it none: no_linklocal_learn.)
    {NET_BR_MULTI_BOOLOPT, 8, NET_BRIDGE_FLAG, RW, "no_linklocal_learn", 0, ANY},
    {48, 4, NET_BRIDGE_NUMBER, RO, NULL, 0, ANY},
    {49, 4, NET_BRIDGE_NUMBER, RW, NULL, 0, ANY},
    {NET_BR_VLAN_PROTOCOL, 2, NET_BRIDGE_BE16, RW, "vlan_protocol", 0x8100, ANY},
    {NET_BR_VLAN_DEFAULT_PVID, 2, NET_BRIDGE_NUMBER, RW, "default_pvid", 1, ANY},
    {41, 1, NET_BRIDGE_NUMBER, RW, "vlan_stats_enabled", 0, 0, 1},
    {NET_BR_VLAN_STATS_PER_PORT, 1, NET_BRIDGE_NUMBER, RW, "vlan_stats_per_port", 0, 0, 1},
    {NET_BR_MCAST_ROUTER, 1, NET_BRIDGE_NUMBER, RW, "multicast_router", 1, 0, 2},
    {23, 1, NET_BRIDGE_FLAG, RW, "multicast_snooping", 1, ANY},
    {24, 1, NET_BRIDGE_FLAG, RW, "multicast_query_use_ifaddr", 0, ANY},
    {25, 1, NET_BRIDGE_FLAG, RW, "multicast_querier", 0, ANY},
    {42, 1, NET_BRIDGE_FLAG, RW, "multicast_stats_enabled", 0, ANY},
    {NET_BR_MCAST_HASH_ELASTICITY, 4, NET_BRIDGE_NUMBER, RW, "hash_elasticity", 16, ANY},
    {27, 4, NET_BRIDGE_NUMBER, RW, "hash_max", 4096, ANY},
    {28, 4, NET_BRIDGE_NUMBER, RW, "multicast_last_member_count", 2, ANY},
    {29, 4, NET_BRIDGE_NUMBER, RW, "multicast_startup_query_count", 2, ANY},
    {43, 1, NET_BRIDGE_NUMBER, RW, "multicast_igmp_version", 2, 2, 3},
    {44, 1, NET_BRIDGE_NUMBER, RW, "multicast_mld_version", 1, 1, 2},
    {30, 8, NET_BRIDGE_NUMBER, RW, "multicast_last_member_interval", 100, ANY},
    {31, 8, NET_BRIDGE_NUMBER, RW, "multicast_membership_interval", 26000, ANY},
    {32, 8, NET_BRIDGE_NUMBER, RW, "multicast_querier_interval", 25500, ANY},
    {NET_BR_MCAST_QUERY_INTVL, 8, NET_BRIDGE_NUMBER, RW, "multicast_query_interval", 12500, ANY},
    {34, 8, NET_BRIDGE_NUMBER, RW, "multicast_query_response_interval", 1000, ANY},
    {NET_BR_MCAST_STARTUP_QUERY_INTVL, 8, NET_BRIDGE_NUMBER, RW, "multicast_startup_query_interval", 3124, ANY},
    {36, 1, NET_BRIDGE_FLAG, RW, "nf_call_iptables", 0, ANY},
    {37, 1, NET_BRIDGE_FLAG, RW, "nf_call_ip6tables", 0, ANY},
    {38, 1, NET_BRIDGE_FLAG, RW, "nf_call_arptables", 0, ANY},
    {NET_BR_FDB_FLUSH, 0, NET_BRIDGE_NUMBER, WO, "flush", 0, ANY},
};
static const struct net_bridge_option port_options[] = {
    {NET_BRPORT_STATE, 1, NET_BRIDGE_NUMBER, 4, true, "state", 0, ANY},
    {NET_BRPORT_PRIORITY, 2, NET_BRIDGE_NUMBER, RW, "priority", 32, 0, 63},
    {NET_BRPORT_COST, 4, NET_BRIDGE_NUMBER, RW, "path_cost", 2, 1, 65535},
    {NET_BRPORT_MODE, 1, NET_BRIDGE_FLAG, RW, "hairpin_mode", 0, ANY},
    {5, 1, NET_BRIDGE_FLAG, RW, "bpdu_guard", 0, ANY},
    {6, 1, NET_BRIDGE_FLAG, RW, "root_block", 0, ANY},
    {7, 1, NET_BRIDGE_FLAG, RW, "multicast_fast_leave", 0, ANY},
    {28, 1, NET_BRIDGE_FLAG, RW, "multicast_to_unicast", 0, ANY},
    {8, 1, NET_BRIDGE_FLAG, RW, "learning", 1, ANY},
    {NET_BRPORT_UNICAST_FLOOD, 1, NET_BRIDGE_FLAG, RW, "unicast_flood", 1, ANY},
    {NET_BRPORT_MCAST_FLOOD, 1, NET_BRIDGE_FLAG, RW, "multicast_flood", 1, ANY},
    {NET_BRPORT_BCAST_FLOOD, 1, NET_BRIDGE_FLAG, RW, "broadcast_flood", 1, ANY},
    {10, 1, NET_BRIDGE_FLAG, RW, "proxyarp", 0, ANY},
    {12, 1, NET_BRIDGE_FLAG, RW, "proxyarp_wifi", 0, ANY},
    {NET_BRPORT_ROOT_ID, 8, NET_BRIDGE_ID, RO, "designated_root", 0, ANY},
    {NET_BRPORT_BRIDGE_ID, 8, NET_BRIDGE_ID, RO, "designated_bridge", 0, ANY},
    {NET_BRPORT_DESIGNATED_PORT, 2, NET_BRIDGE_NUMBER, RO, "designated_port", 0, ANY},
    {16, 2, NET_BRIDGE_NUMBER, RO, "designated_cost", 0, ANY},
    {NET_BRPORT_ID, 2, NET_BRIDGE_HEX, RO, "port_id", 0, ANY},
    {NET_BRPORT_NO, 2, NET_BRIDGE_HEX, RO, "port_no", 0, ANY},
    {19, 1, NET_BRIDGE_NUMBER, RO, "change_ack", 0, ANY},
    {20, 1, NET_BRIDGE_NUMBER, RO, "config_pending", 0, ANY},
    {29, 1, NET_BRIDGE_FLAG, RW, NULL, 0, ANY},
    {NET_BRPORT_GROUP_FWD_MASK, 2, NET_BRIDGE_HEX, RW, "group_fwd_mask", 0, ANY},
    {32, 1, NET_BRIDGE_FLAG, RW, "neigh_suppress", 0, ANY},
    {35, 1, NET_BRIDGE_NUMBER, RO, NULL, 0, ANY},
    {36, 1, NET_BRIDGE_NUMBER, RO, NULL, 0, ANY},
    {NET_BRPORT_ISOLATED, 1, NET_BRIDGE_FLAG, RW, "isolated", 0, ANY},
    {39, 1, NET_BRIDGE_FLAG, RW, NULL, 0, ANY},
    {40, 1, NET_BRIDGE_FLAG, RW, NULL, 0, ANY},
    {43, 1, NET_BRIDGE_FLAG, RW, NULL, 0, ANY},
    {21, 8, NET_BRIDGE_NUMBER, RO, "message_age_timer", 0, ANY},
    {22, 8, NET_BRIDGE_NUMBER, RO, "forward_delay_timer", 0, ANY},
    {23, 8, NET_BRIDGE_NUMBER, RO, "hold_timer", 0, ANY},
    {25, 1, NET_BRIDGE_NUMBER, RW, "multicast_router", 1, 0, 3},
    {37, 4, NET_BRIDGE_NUMBER, RW, NULL, 512, 1, UINT32_MAX},
    {38, 4, NET_BRIDGE_NUMBER, RO, NULL, 0, ANY},
    {41, 4, NET_BRIDGE_NUMBER, RO, NULL, 1, ANY},
    {42, 4, NET_BRIDGE_NUMBER, RW, NULL, 0, ANY},
    {NET_BRPORT_FLUSH, 0, NET_BRIDGE_NUMBER, WO, "flush", 0, ANY},
    {0, 0, NET_BRIDGE_NOTHING, 4, false, "backup_port", 0, ANY},
};
#undef ANY
#undef RO
#undef RW
#undef WO
#define COUNT(array) ((int) (sizeof(array) / sizeof((array)[0])))

const struct net_bridge_option *net_bridge_options(bool port, int *count) {
    *count = port ? COUNT(port_options) : COUNT(bridge_options);
    return port ? port_options : bridge_options;
}

const struct net_bridge_option *net_bridge_file(bool port, int nth) {
    int count;
    const struct net_bridge_option *option = net_bridge_options(port, &count);
    for (; count > 0; count--, option++)
        if (option->file != NULL && nth-- == 0)
            return option;
    return NULL;
}

void net_bridge_conf_init(struct net_bridge_conf *conf) {
    memset(conf, 0, sizeof(*conf));
    for (int i = 0; i < COUNT(bridge_options); i++)
        conf->of[bridge_options[i].number] = bridge_options[i].initial;
}

// `fast`: a link of 10 Gb/s, as a veth says it is, and not one that does not say.
void net_bridge_port_conf_init(struct net_bridge_port_conf *conf, bool fast) {
    memset(conf, 0, sizeof(*conf));
    for (int i = 0; i < COUNT(port_options); i++)
        conf->of[port_options[i].number] = port_options[i].initial;
    conf->of[0] = 0;
    if (!fast)
        conf->of[NET_BRPORT_COST] = 100;
}

static const struct net_bridge_option *option_numbered(bool port, int number) {
    int count;
    const struct net_bridge_option *option = net_bridge_options(port, &count);
    for (; count > 0; count--, option++)
        if (option->number == number && number != 0)
            return option;
    return NULL;
}

// (Out of its limits a time, a cost or a priority is ERANGE, and a choice EINVAL.)
static int within(const struct net_bridge_option *option, uint64_t *value, int outside) {
    if (option->as == NET_BRIDGE_FLAG)
        *value = *value != 0;
    else if (option->max != UINT32_MAX)
        return *value < option->min || *value > option->max ? outside : 0;
    else if (option->size == 2)
        *value = (uint16_t) *value;
    else if (option->as != NET_BRIDGE_MAC)
        *value = (uint32_t) *value;
    return *value < option->min ? outside : 0;
}

int net_bridge_check(const struct net_bridge_conf *conf, int number, uint64_t *value, bool ports) {
    const struct net_bridge_option *option = option_numbered(false, number);
    if (option == NULL || !option->set)
        return _EINVAL;
    if (number == NET_BR_MULTI_BOOLOPT)
        return 0;
    int err = within(option, value, number == NET_BR_HELLO_TIME || number == NET_BR_MAX_AGE ? _ERANGE : _EINVAL);
    if (err < 0)
        return err;
    switch (number) {
        case NET_BR_FORWARD_DELAY:
            // (Any at all while there is no spanning tree to be slow for.)
            return conf->of[NET_BR_STP_STATE] && (*value < 200 || *value > 3000) ? _ERANGE : 0;
        case NET_BR_GROUP_FWD_MASK:
            return *value & 7 ? _EINVAL : 0;
        case NET_BR_GROUP_ADDR:
            // 01:80:c2:00:00:0X, but not those that are another protocol's.
            return *value >> 4 != 0x0180c200000 || ((*value & 15) >= 1 && (*value & 15) <= 3) ? _EINVAL : 0;
        case NET_BR_VLAN_PROTOCOL:
            return *value != 0x8100 && *value != 0x88a8 ? _EPROTONOSUPPORT : 0;
        case NET_BR_VLAN_DEFAULT_PVID:
            return *value >= 4095 ? _EINVAL : 0;
        case NET_BR_VLAN_STATS_PER_PORT:
            return ports && conf->of[NET_BR_VLAN_DEFAULT_PVID] != 0 ? _EBUSY : 0;
        case NET_BR_MCAST_HASH_ELASTICITY:
            *value = option->initial;
            return 0;
        case NET_BR_MCAST_QUERY_INTVL:
        case NET_BR_MCAST_STARTUP_QUERY_INTVL:
            if (*value < 100)
                *value = 100;
            return 0;
    }
    return 0;
}

int net_bridge_port_check(const struct net_bridge_conf *bridge, int number, uint64_t *value, bool running) {
    const struct net_bridge_option *option = option_numbered(true, number);
    if (option == NULL || !option->set)
        return _EINVAL;
    int err = within(option, value, number == NET_BRPORT_PRIORITY || number == NET_BRPORT_COST ? _ERANGE : _EINVAL);
    if (err < 0)
        return err;
    if (number == NET_BRPORT_STATE)
        return *value > 4 ? _EINVAL : bridge->of[NET_BR_STP_STATE] ? _EBUSY : !running ? _ENETDOWN : 0;
    return number == NET_BRPORT_GROUP_FWD_MASK && (*value & 2) ? _EINVAL : 0;
}

size_t net_bridge_show(const struct net_bridge_option *option, const uint64_t *of, char *buf, size_t size) {
    const uint64_t value = of[option->number];
    uint8_t at[8];
    for (int i = 0; i < 8; i++)
        at[i] = (uint8_t) (value >> (8 * (7 - i)));
    switch ((enum net_bridge_as) option->as) {
        case NET_BRIDGE_HEX:
            return (size_t) snprintf(buf, size, "0x%x\n", (unsigned) value);
        case NET_BRIDGE_HEX4:
        case NET_BRIDGE_BE16:
            return (size_t) snprintf(buf, size, "0x%04x\n", (unsigned) value);
        case NET_BRIDGE_MAC:
            return (size_t) snprintf(buf, size, "%02x:%02x:%02x:%02x:%02x:%02x\n", at[2], at[3], at[4], at[5], at[6], at[7]);
        case NET_BRIDGE_ID:
            return (size_t) snprintf(buf, size, "%02x%02x.%02x%02x%02x%02x%02x%02x\n",
                    at[0], at[1], at[2], at[3], at[4], at[5], at[6], at[7]);
        case NET_BRIDGE_NOTHING:
            return 0;
        case NET_BRIDGE_FLAG:
            return (size_t) snprintf(buf, size, "%d\n", (int) (value & 1));
        case NET_BRIDGE_NUMBER:
            break;
    }
    return (size_t) snprintf(buf, size, "%llu\n", (unsigned long long) value);
}

int net_bridge_read(const struct net_bridge_option *option, const char *text, uint64_t *value) {
    if (option->as == NET_BRIDGE_MAC) {
        unsigned at[6];
        int used = 0;
        if (sscanf(text, "%2x:%2x:%2x:%2x:%2x:%2x%n", &at[0], &at[1], &at[2], &at[3], &at[4], &at[5], &used) != 6)
            return _EINVAL;
        *value = 0;
        for (int i = 0; i < 6; i++)
            *value = *value << 8 | at[i];
        return 0;
    }
    char *end;
    if (text[0] < '0' || text[0] > '9')
        return _EINVAL;
    *value = strtoull(text, &end, 0);
    return 0;
}
