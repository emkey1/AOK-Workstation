// Virtual network interfaces: see fs/net_vif.h.

#include <arpa/inet.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/anonfd_ckpt.h"
#include "kernel/errno.h"
#include "kernel/net_ns.h"
#include "kernel/ns_ckpt.h"
#include "util/list.h"
#include "util/sync.h"
#include "kernel/sysctl.h"
#include "fs/net_route.h"
#include "fs/net_packet.h"
#include "fs/net_stack.h"
#include "fs/net_vif.h"
#include "fs/net_bridge.h"

struct net_vif {
    struct list links;          // vifs, under vif_lock
    struct net_namespace *ns;   // NULL: the initial namespace. Not a reference:
                                // the namespace takes its interfaces with it
                                // when it goes (net_vif_namespace_gone)
    int index;
    char name[NET_VIF_NAME_MAX];
    enum net_vif_kind kind;
    bool up;
    unsigned mtu;
    uint8_t mac[6];
    struct net_vif *peer;       // a veth's other end
    struct net_vif *master;     // the bridge it is a port of
    struct net_bridge_conf bridge;      // a bridge's settings
    struct net_bridge_port_conf port;   // a port's. Its state is 1 more than what was asked
                                        // for, or 0: forwarding whenever it can
    uint16_t port_no;
    bool mac_set;               // somebody chose `mac`; a bridge's is its ports' lowest else
    bool id_known;              // ...and its ID has it
    int saved_master;           // its number, while a session is being restored
    int saved_peer;             // ...and its other end's
    struct net_namespace *saved_peer_ns; // ...and whose that is (compared, never followed)
    struct tun *tun;            // a tun's or tap's. Owns a reference.
    int disable_ipv6;           // net.ipv6.conf.NAME.disable_ipv6
    bool ready;                 // it came up, and had its link-local address then
    int conf[NET_VIF_CONFS];    // and the rest of it, and net.ipv4.conf.NAME
    int n_addrs;
    struct net_vif_addr addrs[NET_VIF_MAX_ADDRS];
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
};

struct net_vif_route_entry {
    struct list links;
    struct net_namespace *ns;
    struct net_vif_route route;
};

// The rules of a namespace that has been given some, or had some taken away: of
// one family, in their order.
struct net_vif_rules {
    struct list links;
    struct net_namespace *ns;
    bool v6;
    int count;
    struct net_vif_rule rule[NET_VIF_RULES_MAX];
};

static lock_t vif_lock = LOCK_INITIALIZER;
// Past any the host gives its own.
#define VIF_FIRST_IN_MAIN 4096
static struct list vif_rules = LIST_INITIALIZER(vif_rules);
static struct list vifs = LIST_INITIALIZER(vifs);
static struct list vif_routes = LIST_INITIALIZER(vif_routes);
static atomic_int vif_count, vif_tun_count, vif_main_count;

bool net_vif_any(void) {
    return atomic_load_explicit(&vif_count, memory_order_relaxed) != 0;
}

bool net_vif_main(void) {
    return atomic_load_explicit(&vif_main_count, memory_order_relaxed) != 0;
}

unsigned net_vif_main_index(const char *name) {
    struct net_vif_info vif;
    if (net_vif_get(NULL, 0, name, &vif) == 0)
        return (unsigned) vif.index;
    return host_ifindex_by_name(name);
}

bool net_vif_main_name(unsigned index, char name[NET_VIF_NAME_MAX]) {
    struct net_vif_info vif;
    if (index >= VIF_FIRST_IN_MAIN && net_vif_get(NULL, (int) index, NULL, &vif) == 0) {
        memcpy(name, vif.name, NET_VIF_NAME_MAX);
        return true;
    }
    char host[IF_NAMESIZE];
    if (index == 0 || host_ifname_by_index(index, host) == NULL)
        return false;
    snprintf(name, NET_VIF_NAME_MAX, "%s", host);
    return true;
}

static void vif_link_locals_locked(void);
static bool vif_has_address(const struct net_vif *vif, bool v6, const uint8_t *addr);
static struct net_vif *vif_find_locked(struct net_namespace *ns, int index, const char *name) {
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns)
            continue;
        if (index != 0 ? vif->index == index : (name != NULL && strcmp(vif->name, name) == 0))
            return vif;
    }
    return NULL;
}

// The next free index in `ns`: after "lo" (1) in a private namespace; well
// clear of the host's own in the initial one.
static int vif_next_index_locked(struct net_namespace *ns) {
    int index = ns == NULL ? VIF_FIRST_IN_MAIN : 2;
    struct net_vif *vif;
    bool taken = true;
    while (taken) {
        taken = false;
        list_for_each_entry(&vifs, vif, links) {
            if (vif->ns == ns && vif->index == index) {
                index++;
                taken = true;
                break;
            }
        }
    }
    return index;
}

static bool vif_name_ok(const char *name) {
    size_t len = strlen(name);
    if (len == 0 || len >= NET_VIF_NAME_MAX || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return false;
    for (size_t i = 0; i < len; i++)
        if (name[i] == '/' || name[i] == ':' || name[i] == ' ' || name[i] == '\t' || name[i] == '\n')
            return false;
    return true;
}

// A name for an end nobody named: the kind and the first free number, as
// Linux makes "veth0".
// A name of a request, whose %d is the first number free.
static void vif_expand_name_locked(struct net_namespace *ns, const char *name, char out[NET_VIF_NAME_MAX]) {
    const char *number = strchr(name, '%');
    if (number == NULL) {
        snprintf(out, NET_VIF_NAME_MAX, "%s", name);
    } else if (number[1] != 'd' || strchr(number + 1, '%') != NULL) {
        out[0] = '\0';      // no other pattern is a name
    } else {
        for (int n = 0; n < 10000; n++) {
            snprintf(out, NET_VIF_NAME_MAX, "%.*s%d%s", (int) (number - name), name, n, number + 2);
            if (vif_find_locked(ns, 0, out) == NULL)
                break;
        }
    }
}

// By a link here, or (in the initial namespace) one of the host's.
static bool vif_name_taken_locked(struct net_namespace *ns, const char *name) {
    return vif_find_locked(ns, 0, name) != NULL || strcmp(name, "lo") == 0 ||
        (ns == NULL && host_ifindex_by_name(name) != 0);
}

static void vif_make_name_locked(struct net_namespace *ns, const char *base, char *out) {
    for (int n = 0; n < 10000; n++) {
        snprintf(out, NET_VIF_NAME_MAX, "%s%d", base, n);
        if (!vif_name_taken_locked(ns, out))
            return;
    }
}

static void vif_random_mac(uint8_t mac[6]) {
    arc4random_buf(mac, 6);
    mac[0] = (uint8_t) ((mac[0] & 0xfe) | 0x02);    // unicast, locally administered
}

static struct net_vif *vif_new_locked(struct net_namespace *ns, enum net_vif_kind kind, const char *name) {
    struct net_vif *vif = calloc(1, sizeof(*vif));
    if (vif == NULL)
        return NULL;
    vif->ns = ns;
    vif->index = vif_next_index_locked(ns);
    snprintf(vif->name, sizeof(vif->name), "%s", name);
    vif->kind = kind;
    vif->mtu = 1500;
    vif->disable_ipv6 = sysctl_ipv6_disabled_default(ns);
    sysctl_link_defaults(ns, vif->conf);
    vif_random_mac(vif->mac);
    if (kind == NET_VIF_BRIDGE)
        net_bridge_conf_init(&vif->bridge);
    list_add_tail(&vifs, &vif->links);
    atomic_fetch_add(&vif_count, 1);
    if (ns == NULL)
        atomic_fetch_add(&vif_main_count, 1);
    return vif;
}

// A link's routes go, as it does itself or leaves for another namespace: all of
// them, or those of one family, or (`src`) of either family those that leave from
// an address which is going.
static void vif_routes_drop_locked(struct net_namespace *ns, int index, int v6, const uint8_t *src) {
    struct net_vif_route_entry *entry, *tmp;
    list_for_each_entry_safe(&vif_routes, entry, tmp, links) {
        const struct net_vif_route *route = &entry->route;
        if (entry->ns != ns || (v6 >= 0 && route->v6 != (v6 != 0)))
            continue;
        if (src != NULL ? route->has_src && memcmp(route->src, src, route->v6 ? 16 : 4) == 0 : route->oif == index) {
            list_remove(&entry->links);
            free(entry);
        }
    }
}

static struct net_vif_event *vif_tell_locked(enum net_vif_news news, struct net_namespace *ns, const struct net_vif *vif);

// br_stp_recalculate_bridge_id: a bridge nobody gave an address has the lowest of its
// ports', and with the last of them gone none.
static void bridge_address_locked(struct net_vif *bridge) {
    static const uint8_t none[6];
    const uint8_t *mac = none;
    const struct net_vif *port;
    if (bridge->mac_set)
        return;
    list_for_each_entry(&vifs, port, links)
        if (port->master == bridge && (mac == none || memcmp(port->mac, mac, 6) < 0))
            mac = port->mac;
    bridge->id_known = true;
    if (memcmp(bridge->mac, mac, 6) == 0)
        return;
    memcpy(bridge->mac, mac, 6);
    vif_tell_locked(NET_VIF_NEWS_LINK, bridge->ns, bridge);
}

// A port of `master` from now on, or of none.
static void vif_master_locked(struct net_vif *vif, struct net_vif *master) {
    struct net_vif *was = vif->master;
    if (was == master)
        return;
    vif->master = NULL;
    if (was != NULL)
        bridge_address_locked(was);
    if (master == NULL)
        return;
    net_bridge_port_conf_init(&vif->port, vif->kind == NET_VIF_VETH);
    bool taken = true;
    vif->port_no = 1;
    while (taken) {
        const struct net_vif *port;
        taken = false;
        list_for_each_entry(&vifs, port, links)
            taken |= port->master == master && port->port_no == vif->port_no;
        vif->port_no += taken;
    }
    vif->master = master;
    bridge_address_locked(master);
}

static void vif_free_locked(struct net_vif *vif) {
    // The far end outlives this one by a moment, and is still described.
    if (vif->peer != NULL) {
        vif->peer->peer = NULL;
        vif->peer = NULL;
    }
    // Its ports are ports no more.
    struct net_vif *port;
    list_for_each_entry(&vifs, port, links) {
        if (port->master == vif) {
            port->master = NULL;
            vif_tell_locked(NET_VIF_NEWS_LINK, port->ns, port);
        }
    }
    vif_tell_locked(NET_VIF_NEWS_LINK_GONE, vif->ns, vif);
    vif_routes_drop_locked(vif->ns, vif->index, -1, NULL);
    list_remove(&vif->links);
    vif_master_locked(vif, NULL);
    atomic_fetch_sub(&vif_count, 1);
    if (vif->ns == NULL)
        atomic_fetch_sub(&vif_main_count, 1);
    if (vif->tun != NULL) {
        atomic_fetch_sub(&vif_tun_count, 1);
        tun_link_gone(vif->tun);
    }
    free(vif);
}

// Up with a carrier: a veth's peer up too, a tun held by a program, a bridge with a
// port that has one.
static bool vif_lower_up(const struct net_vif *vif) {
    if (vif->tun != NULL)
        return vif->up && tun_carrier(vif->tun);
    if (vif->kind == NET_VIF_BRIDGE && vif->up) {
        const struct net_vif *port;
        list_for_each_entry(&vifs, port, links)
            if (port->master == vif && vif_lower_up(port))
                return true;
        return false;
    }
    return vif->up && (vif->kind != NET_VIF_VETH || (vif->peer != NULL && vif->peer->up));
}

// A port's BR_STATE_*: it forwards whenever it can, unless it was told something else.
static int port_state(const struct net_vif *port) {
    return !port->master->up || !vif_lower_up(port) ? NET_BRPORT_DISABLED :
        port->port.of[NET_BRPORT_STATE] != 0 ? (int) port->port.of[NET_BRPORT_STATE] - 1 : NET_BRPORT_FORWARDING;
}

// Does what came in by one port of a bridge (NULL: it is the bridge's own) go out by
// another?
static bool port_passes(const struct net_vif *from, const struct net_vif *to) {
    return port_state(to) == NET_BRPORT_FORWARDING && (from != to || from->port.of[NET_BRPORT_MODE]) &&
        (from == NULL || !from->port.of[NET_BRPORT_ISOLATED] || !to->port.of[NET_BRPORT_ISOLATED]);
}

// Has it routes that are alive? A bridge's are, with nobody on it: what is for its
// subnet is not to go anywhere else for that.
static bool vif_routes_up(const struct net_vif *vif) {
    return vif->kind == NET_VIF_BRIDGE ? vif->up : vif_lower_up(vif);
}

// The numbers a namespace has for those its veths lead to, each given when it is
// first asked for.
struct ns_number {
    struct list links;
    const struct net_namespace *of, *other;
    int number;
};
static struct list ns_numbers = LIST_INITIALIZER(ns_numbers);

static int ns_number_locked(const struct net_namespace *of, const struct net_namespace *other) {
    struct ns_number *known;
    int number = 0;
    bool taken = true;
    list_for_each_entry(&ns_numbers, known, links)
        if (known->of == of && known->other == other)
            return known->number;
    while (taken) {
        taken = false;
        list_for_each_entry(&ns_numbers, known, links)
            taken |= known->of == of && known->number == number;
        number += taken;
    }
    if ((known = malloc(sizeof(*known))) != NULL) {
        *known = (struct ns_number) {.of = of, .other = other, .number = number};
        list_add(&ns_numbers, &known->links);
    }
    return number;
}

int net_vif_ns_number(const struct net_namespace *ns, const struct net_namespace *other) {
    int number = -1;
    struct ns_number *known;
    lock(&vif_lock, 0);
    list_for_each_entry(&ns_numbers, known, links)
        if (known->of == ns && known->other == other)
            number = known->number;
    unlock(&vif_lock);
    return number;
}

int net_vif_ns_number_next(const struct net_namespace *ns, int number) {
    int next = -1;
    struct ns_number *known;
    lock(&vif_lock, 0);
    list_for_each_entry(&ns_numbers, known, links)
        if (known->of == ns && known->number > number && (next < 0 || known->number < next))
            next = known->number;
    unlock(&vif_lock);
    return next;
}

static void vif_info(const struct net_vif *vif, struct net_vif_info *out) {
    memset(out, 0, sizeof(*out));
    out->index = vif->index;
    memcpy(out->name, vif->name, sizeof(out->name));
    out->kind = vif->kind;
    out->up = vif->up;
    out->lower_up = vif_lower_up(vif);
    out->mtu = vif->mtu;
    memcpy(out->mac, vif->mac, sizeof(out->mac));
    if (vif->peer != NULL) {
        out->peer_index = vif->peer->index;
        out->peer_here = vif->peer->ns == vif->ns;
        out->peer_ns_id = out->peer_here ? 0 : ns_number_locked(vif->ns, vif->peer->ns);
    }
    out->master_index = vif->master != NULL ? vif->master->index : 0;
    out->n_addrs = vif->n_addrs;
    memcpy(out->addrs, vif->addrs, sizeof(out->addrs));
    out->rx_packets = vif->rx_packets;
    out->rx_bytes = vif->rx_bytes;
    out->tx_packets = vif->tx_packets;
    out->tx_bytes = vif->tx_bytes;
    static const char *const names[] = {[NET_VIF_VETH] = "veth", [NET_VIF_DUMMY] = "dummy",
                                        [NET_VIF_TUN] = "tun", [NET_VIF_TAP] = "tun",
                                        [NET_VIF_BRIDGE] = "bridge"};
    out->kind_name = names[vif->kind];
    out->qlen = vif->kind == NET_VIF_TUN ? 500 : 1000;
    out->ether = out->broadcast = vif->kind != NET_VIF_TUN;
    out->multicast = vif->kind != NET_VIF_DUMMY;
    out->noarp = vif->kind == NET_VIF_DUMMY || vif->kind == NET_VIF_TUN;
    if (vif->tun != NULL) {
        tun_info(vif->tun, &out->tun);
        out->rx_packets = out->tun.rx_packets;
        out->rx_bytes = out->tun.rx_bytes;
        out->tx_packets = out->tun.tx_packets;
        out->tx_bytes = out->tun.tx_bytes;
    }
}

int net_vif_list(struct net_namespace *ns, struct net_vif_info *out, int max) {
    if (!net_vif_any())
        return 0;
    int count = 0;
    lock(&vif_lock, 0);
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns)
            continue;
        if (out != NULL && count < max)
            vif_info(vif, &out[count]);
        count++;
    }
    unlock(&vif_lock);
    return count;
}

int net_vif_get(struct net_namespace *ns, int index, const char *name, struct net_vif_info *out) {
    if (!net_vif_any())
        return _ENODEV;
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, name);
    if (vif != NULL && out != NULL)
        vif_info(vif, out);
    unlock(&vif_lock);
    return vif != NULL ? 0 : _ENODEV;
}

int net_vif_first(struct net_namespace *ns) {
    int first = 0;
    struct net_vif *vif;
    lock(&vif_lock, 0);
    list_for_each_entry(&vifs, vif, links)
        if (vif->ns == ns && vif_routes_up(vif) && (first == 0 || vif->index < first))
            first = vif->index;
    unlock(&vif_lock);
    return first;
}

int net_vif_conf_get(struct net_namespace *ns, int index, enum net_vif_conf which, int *value) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif != NULL)
        *value = vif->conf[which];
    unlock(&vif_lock);
    return vif != NULL ? 0 : _ENODEV;
}

int net_vif_conf_set(struct net_namespace *ns, int index, enum net_vif_conf which, int value) {
    lock(&vif_lock, 0);
    struct net_vif *vif;
    int err = index == 0 ? 0 : _ENODEV;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || (index != 0 && vif->index != index))
            continue;
        vif->conf[which] = value;
        err = 0;
    }
    unlock(&vif_lock);
    return err;
}

// ---- telling whoever listens ------------------------------------------------------

static struct net_vif_event *vif_events, **vif_events_end = &vif_events;

static struct net_vif_event *vif_tell_locked(enum net_vif_news news, struct net_namespace *ns, const struct net_vif *vif) {
    struct net_vif_event *event = calloc(1, sizeof(*event));
    if (event == NULL)
        return NULL;
    event->news = news;
    event->ns = ns;
    if (vif != NULL)
        vif_info(vif, &event->vif);
    *vif_events_end = event;
    vif_events_end = &event->next;
    return event;
}

static void vif_tell_addr_locked(enum net_vif_news news, const struct net_vif *vif, const struct net_vif_addr *addr) {
    struct net_vif_event *event = vif_tell_locked(news, vif->ns, vif);
    if (event != NULL) {
        event->vif.addrs[0] = *addr;
        event->vif.n_addrs = 1;
    }
}

static void vif_tell_route_locked(enum net_vif_news news, struct net_namespace *ns, const struct net_vif_route *route) {
    struct net_vif_event *event = vif_tell_locked(news, ns, NULL);
    if (event != NULL)
        event->route = *route;
}

static void vif_tell_rule_locked(enum net_vif_news news, struct net_namespace *ns, const struct net_vif_rule *rule) {
    struct net_vif_event *event = vif_tell_locked(news, ns, NULL);
    if (event != NULL)
        event->rule = *rule;
}

// Let go of the lock, and then say what happened under it.
static void vif_unlock_and_tell(void) {
    struct net_vif_event *event = vif_events, *next;
    vif_events = NULL;
    vif_events_end = &vif_events;
    unlock(&vif_lock);
    for (; event != NULL; event = next) {
        next = event->next;
        netlink_vif_event(event);
        free(event);
    }
}

// The subnet an address and prefix name.
static void addr_mask(bool v6, const uint8_t *in, uint8_t prefix, uint8_t *out) {
    int bytes = v6 ? 16 : 4;
    memset(out, 0, 16);
    for (int i = 0; i < bytes; i++) {
        int bits = (int) prefix - i * 8;
        uint8_t mask = bits >= 8 ? 0xff : bits <= 0 ? 0 : (uint8_t) (0xff << (8 - bits));
        out[i] = in[i] & mask;
    }
}

static bool addr_in(bool v6, const uint8_t *addr, const uint8_t *net, uint8_t prefix) {
    uint8_t a[16], b[16];
    addr_mask(v6, addr, prefix, a);
    addr_mask(v6, net, prefix, b);
    return memcmp(a, b, v6 ? 16 : 4) == 0;
}

static bool addr_eq(bool v6, const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, v6 ? 16 : 4) == 0;
}

// Does an address make a route to its subnet? One that is all of it does not,
// on IPv4: that is its own address and no more.
static bool addr_has_route(const struct net_vif_addr *a) {
    if (a->no_prefix_route || a->route_deleted)
        return false;
    return a->v6 || a->prefix < 32 || !addr_eq(false, a->addr, a->dst);
}

bool net_vif_addr_secondary(const struct net_vif_addr *addrs, int i) {
    for (int j = 0; j < i; j++)
        if (addrs[j].v6 == addrs[i].v6 && addrs[j].prefix == addrs[i].prefix &&
                addr_in(addrs[i].v6, addrs[i].dst, addrs[j].dst, addrs[j].prefix))
            return true;
    return false;
}

// In the order Linux's table is read: IPv4's by place, the longer prefix of one
// first, then the lower metric; and those alike as they were added.
static bool route_before(const struct net_vif_route *a, const struct net_vif_route *b) {
    if (a->table != b->table)
        return a->table < b->table;
    if (a->v6 || b->v6)
        return !a->v6 && b->v6;
    int place = memcmp(a->dst, b->dst, 4);
    if (place != 0)
        return place < 0;
    return a->prefix != b->prefix ? a->prefix > b->prefix : a->metric < b->metric;
}

static void routes_sort(struct net_vif_route *routes, int count) {
    for (int i = 1; i < count; i++) {
        struct net_vif_route route = routes[i];
        int j = i;
        for (; j > 0 && route_before(&route, &routes[j - 1]); j--)
            routes[j] = routes[j - 1];
        routes[j] = route;
    }
}

static void vif_connected_route(const struct net_vif *vif, int i, struct net_vif_route *route) {
    memset(route, 0, sizeof(*route));
    route->v6 = vif->addrs[i].v6;
    route->prefix = vif->addrs[i].prefix;
    addr_mask(route->v6, vif->addrs[i].dst, route->prefix, route->dst);
    memcpy(route->src, vif->addrs[i].addr, sizeof(route->src));
    route->has_src = true;
    route->oif = vif->index;
    route->connected = true;
    route->type = NET_VIF_RTN_UNICAST;
    route->protocol = 2;                    // RTPROT_KERNEL
    route->scope = route->v6 ? 0 : 253;     // RT_SCOPE_LINK
    route->metric = route->v6 ? NET_VIF_METRIC6_CONNECTED : 0;
    route->table = NET_VIF_TABLE_MAIN;
}

struct net_vif_route *net_vif_routes(struct net_namespace *ns, int *count_out) {
    *count_out = 0;
    struct net_vif_route *out = NULL;
    lock(&vif_lock, 0);
    int most = 0, count = 0;
    struct net_vif *vif;
    struct net_vif_route_entry *entry;
    list_for_each_entry(&vifs, vif, links)
        most += vif->ns == ns ? vif->n_addrs : 0;
    list_for_each_entry(&vif_routes, entry, links)
        most += entry->ns == ns;
    if (most == 0 || (out = calloc((size_t) most, sizeof(*out))) == NULL) {
        unlock(&vif_lock);
        return NULL;
    }
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || !vif->up)
            continue;
        for (int i = 0; i < vif->n_addrs; i++)
            if (addr_has_route(&vif->addrs[i]) && !net_vif_addr_secondary(vif->addrs, i))
                vif_connected_route(vif, i, &out[count++]);
    }
    list_for_each_entry(&vif_routes, entry, links)
        if (entry->ns == ns)
            out[count++] = entry->route;
    unlock(&vif_lock);
    routes_sort(out, count);
    *count_out = count;
    return out;
}

int net_vif_create(struct net_namespace *ns, enum net_vif_kind kind, const char *name,
        const char *peer_name, struct net_namespace *peer_ns) {
    if (kind != NET_VIF_VETH && kind != NET_VIF_DUMMY && kind != NET_VIF_BRIDGE)
        return _EOPNOTSUPP;
    lock(&vif_lock, 0);
    char own[NET_VIF_NAME_MAX], other[NET_VIF_NAME_MAX];
    if (name != NULL && name[0] != '\0')
        vif_expand_name_locked(ns, name, own);
    else
        vif_make_name_locked(ns, kind == NET_VIF_VETH ? "veth" : kind == NET_VIF_BRIDGE ? "bridge" : "dummy", own);
    if (!vif_name_ok(own)) {
        unlock(&vif_lock);
        return _EINVAL;
    }
    if (vif_name_taken_locked(ns, own)) {
        unlock(&vif_lock);
        return _EEXIST;
    }
    if (kind == NET_VIF_VETH) {
        if (peer_name != NULL && peer_name[0] != '\0') {
            vif_expand_name_locked(peer_ns, peer_name, other);
        } else {
            vif_make_name_locked(peer_ns, "veth", other);
            // (Not the near end's name, in one namespace.)
            if (peer_ns == ns && strcmp(other, own) == 0) {
                char base[NET_VIF_NAME_MAX];
                snprintf(base, sizeof(base), "%.10sp", own);
                vif_make_name_locked(peer_ns, base, other);
            }
        }
        if (!vif_name_ok(other)) {
            unlock(&vif_lock);
            return _EINVAL;
        }
        if (vif_name_taken_locked(peer_ns, other) || (peer_ns == ns && strcmp(other, own) == 0)) {
            unlock(&vif_lock);
            return _EEXIST;
        }
    }
    // A veth's peer first, as veth_newlink registers it (so in one
    // namespace the peer has the lower index).
    struct net_vif *peer = NULL;
    if (kind == NET_VIF_VETH && (peer = vif_new_locked(peer_ns, kind, other)) == NULL) {
        unlock(&vif_lock);
        return _ENOMEM;
    }
    struct net_vif *vif = vif_new_locked(ns, kind, own);
    if (vif == NULL) {
        if (peer != NULL)
            vif_free_locked(peer);
        unlock(&vif_lock);
        return _ENOMEM;
    }
    if (peer != NULL) {
        vif->peer = peer;
        peer->peer = vif;
    }
    if (peer != NULL)
        vif_tell_locked(NET_VIF_NEWS_LINK, peer_ns, peer);
    vif_tell_locked(NET_VIF_NEWS_LINK, ns, vif);
    const int index = vif->index;
    vif_unlock_and_tell();
    return index;
}

int net_vif_delete(struct net_namespace *ns, int index) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif == NULL) {
        unlock(&vif_lock);
        return _ENODEV;
    }
    if (vif->peer != NULL)
        vif_free_locked(vif->peer);
    vif_free_locked(vif);
    vif_unlock_and_tell();
    net_stack_links_changed();
    return 0;
}

// An ID: a bridge's priority, then its address.
static uint64_t bridge_id_locked(const struct net_vif *bridge) {
    uint64_t id = bridge->bridge.of[NET_BR_PRIORITY];
    for (int i = 0; i < 6; i++)
        id = id << 8 | (bridge->id_known ? bridge->mac[i] : 0);
    return id;
}

int net_vif_bridge_state(struct net_namespace *ns, int index, struct net_bridge_state *out) {
    memset(out, 0, sizeof(*out));
    lock(&vif_lock, 0);
    const struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif == NULL) {
        unlock(&vif_lock);
        return _ENODEV;
    }
    out->is_bridge = vif->kind == NET_VIF_BRIDGE;
    out->is_port = vif->master != NULL;
    if (out->is_bridge) {
        out->conf = vif->bridge;
        out->conf.of[NET_BR_BRIDGE_ID] = out->conf.of[NET_BR_ROOT_ID] = bridge_id_locked(vif);
    }
    if (out->is_port) {
        uint64_t *of = out->port.of;
        out->bridge = vif->master->index;
        out->port = vif->port;
        of[NET_BRPORT_STATE] = (uint64_t) port_state(vif);
        of[NET_BRPORT_ROOT_ID] = of[NET_BRPORT_BRIDGE_ID] = bridge_id_locked(vif->master);
        of[NET_BRPORT_NO] = vif->port_no;
        of[NET_BRPORT_ID] = of[NET_BRPORT_DESIGNATED_PORT] = (uint16_t) (of[NET_BRPORT_PRIORITY] << 10 | vif->port_no);
    }
    unlock(&vif_lock);
    return 0;
}

int net_vif_bridge_set(struct net_namespace *ns, int index, bool port, const struct net_bridge_setting *set, int count) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif == NULL || (port ? vif->master == NULL : vif->kind != NET_VIF_BRIDGE)) {
        unlock(&vif_lock);
        return vif == NULL ? _ENODEV : _EOPNOTSUPP;
    }
    bool ports = false;
    const struct net_vif *other;
    list_for_each_entry(&vifs, other, links)
        ports |= other->master == vif;
    int err = 0, done = 0;
    for (; done < count; done++) {
        const int number = set[done].number;
        uint64_t value = set[done].value;
        err = port ? net_bridge_port_check(&vif->master->bridge, number, &value, vif_lower_up(vif)) :
            net_bridge_check(&vif->bridge, number, &value, ports);
        if (err < 0)
            break;
        if (port) {
            // (Nothing blocks where there is no spanning tree: that port forwards.)
            vif->port.of[number] = number != NET_BRPORT_STATE ? value : value == 4 ? 0 : value + 1;
            continue;
        }
        uint64_t *of = vif->bridge.of;
        if (number == NET_BR_MULTI_BOOLOPT)     // (the values, and above them which of them)
            value = (of[number] & ~(value >> 32)) | (value & (value >> 32) & 7);
        of[number] = value;
        // A spanning tree has its limits for what was anything before.
        if (number == NET_BR_STP_STATE && value != 0)
            of[NET_BR_FORWARD_DELAY] = of[NET_BR_FORWARD_DELAY] < 200 ? 200 :
                of[NET_BR_FORWARD_DELAY] > 3000 ? 3000 : of[NET_BR_FORWARD_DELAY];
    }
    if (done > 0)
        vif_tell_locked(NET_VIF_NEWS_LINK, vif->ns, vif);
    vif_unlock_and_tell();
    return err;
}

int net_vif_bridge_neighbours(struct net_namespace *ns, int bridge, struct net_bridge_neighbour *out, int max) {
    int count = 0;
    lock(&vif_lock, 0);
    const struct net_vif *vif, *port;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || vif->kind != NET_VIF_BRIDGE || (bridge != 0 && vif->index != bridge))
            continue;
        bool own = !vif->id_known;
        list_for_each_entry(&vifs, port, links) {
            if (port->master != vif)
                continue;
            struct net_bridge_neighbour at = {.link = port->index, .bridge = vif->index, .port_no = port->port_no};
            if (port->peer != NULL && port_state(port) == NET_BRPORT_FORWARDING) {
                memcpy(at.mac, port->peer->mac, 6);
                if (count < max)
                    out[count] = at;
                count++;
            }
            at.own = true;
            memcpy(at.mac, port->mac, 6);
            own |= memcmp(port->mac, vif->mac, 6) == 0;
            if (count < max)
                out[count] = at;
            count++;
        }
        if (own)
            continue;
        if (count < max) {
            out[count] = (struct net_bridge_neighbour) {.own = true, .link = vif->index, .bridge = vif->index};
            memcpy(out[count].mac, vif->mac, 6);
        }
        count++;
    }
    unlock(&vif_lock);
    return count < max ? count : max;
}

int net_vif_change(struct net_namespace *ns, int index, const struct net_vif_change *change) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif == NULL) {
        unlock(&vif_lock);
        return _ENODEV;
    }
    struct net_namespace *where = change->move ? change->to_ns : ns;
    // (A bridge stays with its ports.)
    if (vif->kind == NET_VIF_BRIDGE && where != ns) {
        unlock(&vif_lock);
        return _EINVAL;
    }
    char name[NET_VIF_NAME_MAX];
    if (change->name != NULL && change->name[0] != '\0' && strcmp(change->name, vif->name) != 0)
        vif_expand_name_locked(where, change->name, name);
    else
        snprintf(name, sizeof(name), "%s", vif->name);
    if (!vif_name_ok(name)) {
        unlock(&vif_lock);
        return _EINVAL;
    }
    struct net_vif *clash = vif_find_locked(where, 0, name);
    if ((clash != NULL && clash != vif) || (clash == NULL && where == NULL && host_ifindex_by_name(name) != 0)) {
        unlock(&vif_lock);
        return _EEXIST;
    }
    if (change->mtu != 0 && (change->mtu < 68 || change->mtu > 65535)) {
        unlock(&vif_lock);
        return _EINVAL;
    }
    struct net_vif *master = change->set_master && change->master != 0 ? vif_find_locked(ns, change->master, NULL) : NULL;
    if (change->set_master && change->master != 0) {
        // A bridge goes into no other, and no tun has the addresses for one.
        int err = master == NULL ? _EINVAL : master->kind != NET_VIF_BRIDGE ? _EOPNOTSUPP :
            vif->kind == NET_VIF_BRIDGE ? _ELOOP : vif->kind == NET_VIF_TUN ? _EINVAL : 0;
        if (err != 0) {
            unlock(&vif_lock);
            return err;
        }
    }
    if (change->set_master)
        vif_master_locked(vif, master);
    snprintf(vif->name, sizeof(vif->name), "%s", name);
    if (change->mtu != 0)
        vif->mtu = change->mtu;
    if (change->mac != NULL) {
        memcpy(vif->mac, change->mac, 6);
        vif->mac_set = vif->id_known = true;
        if (vif->master != NULL)
            bridge_address_locked(vif->master);
    }
    if (change->move && change->to_ns != ns) {
        // Into another namespace it goes down, without its addresses and
        // routes, as on Linux; it keeps its index if that is free there.
        vif_routes_drop_locked(ns, vif->index, -1, NULL);
        vif->up = vif->ready = false;
        vif->n_addrs = 0;
        vif_master_locked(vif, NULL);
        int old_index = vif->index;
        if (ns == NULL)
            atomic_fetch_sub(&vif_main_count, 1);
        else if (change->to_ns == NULL)
            atomic_fetch_add(&vif_main_count, 1);
        vif_tell_locked(NET_VIF_NEWS_LINK_GONE, ns, vif);
        vif->ns = change->to_ns;
        vif->index = 0;
        struct net_vif *other;
        bool free_there = true;
        list_for_each_entry(&vifs, other, links)
            if (other != vif && other->ns == change->to_ns && other->index == old_index)
                free_there = false;
        if ((change->to_ns == NULL && old_index < VIF_FIRST_IN_MAIN) || (change->to_ns != NULL && old_index < 2))
            free_there = false;
        vif->index = free_there ? old_index : vif_next_index_locked(change->to_ns);
    } else if (change->up >= 0) {
        const bool was_up = vif->up;
        vif->up = change->up != 0;
        if (was_up && !vif->up) {
            // Its routes go with it, and its IPv6 addresses (addrconf_ifdown).
            vif_routes_drop_locked(ns, vif->index, -1, NULL);
            int kept = 0;
            for (int i = 0; i < vif->n_addrs; i++) {
                if (!vif->addrs[i].v6)
                    vif->addrs[kept++] = vif->addrs[i];
                else
                    vif_tell_addr_locked(NET_VIF_NEWS_ADDR_GONE, vif, &vif->addrs[i]);
            }
            vif->n_addrs = kept;
            vif->ready = false;
        }
        for (int i = 0; i < vif->n_addrs && !was_up; i++)
            vif->addrs[i].route_deleted = false;
        // A port that went down forgets what state it was to be in.
        struct net_vif *port;
        list_for_each_entry(&vifs, port, links)
            if (port->master != NULL && port_state(port) == NET_BRPORT_DISABLED)
                port->port.of[NET_BRPORT_STATE] = 0;
    }
    if (vif->tun != NULL)
        tun_link_up(vif->tun, vif->up);
    vif_tell_locked(NET_VIF_NEWS_LINK, vif->ns, vif);
    vif_link_locals_locked();
    vif_unlock_and_tell();
    net_stack_links_changed();
    return 0;
}

// An address goes, with the routes that leave from it; and with a link's last IPv4
// one, all its IPv4 routes (fib_inetaddr_event).
static void vif_address_drop_locked(struct net_vif *vif, int which) {
    const struct net_vif_addr gone = vif->addrs[which];
    vif_tell_addr_locked(NET_VIF_NEWS_ADDR_GONE, vif, &gone);
    memmove(&vif->addrs[which], &vif->addrs[which + 1],
            (size_t) (vif->n_addrs - which - 1) * sizeof(vif->addrs[0]));
    vif->n_addrs--;
    vif_routes_drop_locked(vif->ns, vif->index, gone.v6, gone.addr);
    for (int i = 0; i < vif->n_addrs; i++)
        if (!vif->addrs[i].v6)
            return;
    if (!gone.v6)
        vif_routes_drop_locked(vif->ns, vif->index, false, NULL);
}

bool net_is_link_scope(const uint8_t *addr) {
    return addr[0] == 0xff ? (addr[1] & 0xf) == 1 || (addr[1] & 0xf) == 2 : addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80;
}

// (Linux keeps IPv6's by how far they reach, so the link-local one is last.)
static void vif_address_put_locked(struct net_vif *vif, const struct net_vif_addr *addr) {
    int at = vif->n_addrs++;
    while (addr->v6 && !net_is_link_scope(addr->addr) && at > 0 && vif->addrs[at - 1].v6 && net_is_link_scope(vif->addrs[at - 1].addr)) {
        vif->addrs[at] = vif->addrs[at - 1];
        at--;
    }
    vif->addrs[at] = *addr;
    vif_tell_addr_locked(NET_VIF_NEWS_ADDR, vif, addr);
}

// Each link has an IPv6 address of its own, made of its hardware address, from when it
// first has a carrier (addrconf_dev_config) until it goes down. One that is taken away
// is not made again before that. A bridge needs no port for it, unless it was given a
// hardware address, which Linux leaves it without a carrier for. A tun has no hardware address, and none of these.
static void vif_link_locals_locked(void) {
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ready || vif->disable_ipv6 || vif->kind == NET_VIF_TUN || !(vif->kind == NET_VIF_BRIDGE && !vif->mac_set ? vif->up : vif_lower_up(vif)))
            continue;
        vif->ready = true;
        struct net_vif_addr a = {.v6 = true, .prefix = 64, .addr = {0xfe, 0x80, [8] = vif->mac[0] ^ 2, vif->mac[1], vif->mac[2],
            0xff, 0xfe, vif->mac[3], vif->mac[4], vif->mac[5]}};
        memcpy(a.dst, a.addr, 16);
        if (!vif_has_address(vif, true, a.addr) && vif->n_addrs < NET_VIF_MAX_ADDRS)
            vif_address_put_locked(vif, &a);
    }
}

void net_vif_carrier_changed(void) {
    lock(&vif_lock, 0);
    vif_link_locals_locked();
    vif_unlock_and_tell();
    net_stack_links_changed();
}

int net_vif_address(struct net_namespace *ns, int index, bool add, const struct net_vif_addr *addr, bool any_peer) {
    if (addr->prefix > (addr->v6 ? 128 : 32))
        return _EINVAL;
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif == NULL) {
        unlock(&vif_lock);
        return _ENODEV;
    }
    int found = -1;
    for (int i = 0; i < vif->n_addrs; i++)
        // (Another prefix, or on IPv4 another subnet at the far end, makes it
        // another address. A deletion that names no far end takes the first.)
        if (found < 0 && vif->addrs[i].v6 == addr->v6 && addr_eq(addr->v6, vif->addrs[i].addr, addr->addr) &&
                (addr->v6 || any_peer || (vif->addrs[i].prefix == addr->prefix &&
                    addr_in(false, addr->dst, vif->addrs[i].dst, addr->prefix))))
            found = i;
    int err = 0;
    if (add) {
        if (found >= 0)
            err = _EEXIST;
        else if (addr->v6 && vif->disable_ipv6)
            err = _EACCES;
        else if (vif->n_addrs == NET_VIF_MAX_ADDRS)
            err = _ENOSPC;
        else {
            vif_address_put_locked(vif, addr);
        }
    } else if (found < 0) {
        err = _EADDRNOTAVAIL;
    } else {
        // (In order, for the first of a subnet is its primary one.)
        vif_address_drop_locked(vif, found);
    }
    vif_unlock_and_tell();
    net_stack_links_changed();
    return err;
}

int net_vif_after(struct net_namespace *ns, int index) {
    int next = 0;
    lock(&vif_lock, 0);
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links)
        if (vif->ns == ns && vif->index > index && (next == 0 || vif->index < next))
            next = vif->index;
    unlock(&vif_lock);
    return next;
}

int net_vif_ipv6_disabled(struct net_namespace *ns, int index) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    int disabled = vif != NULL ? vif->disable_ipv6 : _ENODEV;
    unlock(&vif_lock);
    return disabled;
}

int net_vif_disable_ipv6(struct net_namespace *ns, int index, int disable) {
    int err = index == 0 ? 0 : _ENODEV;
    lock(&vif_lock, 0);
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || (index != 0 && vif->index != index))
            continue;
        err = 0;
        vif->disable_ipv6 = disable;
        for (int i = vif->n_addrs - 1; disable && i >= 0; i--)
            if (vif->addrs[i].v6)
                vif_address_drop_locked(vif, i);
        if (disable)
            vif->ready = false;
    }
    vif_link_locals_locked();
    vif_unlock_and_tell();
    net_stack_links_changed();
    return err;
}

// An address's class, which is its prefix until it is told another.
static int addr4_class_prefix(const uint8_t *addr) {
    return addr[0] < 128 ? 8 : addr[0] < 192 ? 16 : 24;
}

static void addr4_broadcast(const struct net_vif_addr *a, uint8_t *out) {
    uint32_t addr, mask = a->prefix == 0 ? 0 : htonl(0xffffffffu << (32 - a->prefix));
    memcpy(&addr, a->addr, 4);
    addr |= ~mask;
    memcpy(out, &addr, 4);
}

int net_vif_set_address4(struct net_namespace *ns, int index, enum net_vif_addr4_part part, const uint8_t value[4]) {
    static const uint8_t none[4];
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    int first = 0, err = 0;
    while (vif != NULL && first < vif->n_addrs && vif->addrs[first].v6)
        first++;
    const bool have = vif != NULL && first < vif->n_addrs;
    struct net_vif_addr *a = have ? &vif->addrs[first] : NULL;
    if (vif == NULL) {
        err = _ENODEV;
    } else if (part == NET_VIF_ADDR4_LOCAL && memcmp(value, none, 4) == 0) {
        if (have) {
            vif_address_drop_locked(vif, first);
        }
    } else if (part == NET_VIF_ADDR4_LOCAL) {
        if (!have && vif->n_addrs == NET_VIF_MAX_ADDRS) {
            err = _ENOSPC;
        } else {
            if (!have)
                a = &vif->addrs[vif->n_addrs++];
            // Point to point there is no subnet to be in.
            const bool point = vif->kind == NET_VIF_TUN;
            *a = (struct net_vif_addr) {.prefix = point ? 32 : (uint8_t) addr4_class_prefix(value)};
            memcpy(a->addr, value, 4);
            memcpy(a->dst, value, 4);
            if (!point)
                addr4_broadcast(a, a->broadcast);
        }
    } else if (!have) {
        err = _EADDRNOTAVAIL;
    } else if (part == NET_VIF_ADDR4_PEER) {
        memcpy(a->dst, value, 4);
    } else if (part == NET_VIF_ADDR4_BROADCAST) {
        memcpy(a->broadcast, value, 4);
    } else {
        // The broadcast address goes along, unless it was given one of its own.
        uint8_t usual[4];
        uint32_t mask;
        addr4_broadcast(a, usual);
        memcpy(&mask, value, 4);
        a->prefix = (uint8_t) __builtin_popcount(mask);
        if (vif->kind != NET_VIF_TUN && a->prefix < 31 && memcmp(a->broadcast, usual, 4) == 0)
            addr4_broadcast(a, a->broadcast);
    }
    if (err == 0 && a != NULL && !(part == NET_VIF_ADDR4_LOCAL && memcmp(value, none, 4) == 0))
        vif_tell_addr_locked(NET_VIF_NEWS_ADDR, vif, a);
    vif_unlock_and_tell();
    net_stack_links_changed();
    return err;
}

static bool vif_has_address(const struct net_vif *vif, bool v6, const uint8_t *addr) {
    for (int i = 0; i < vif->n_addrs && vif->up; i++)
        if (vif->addrs[i].v6 == v6 && addr_eq(v6, vif->addrs[i].addr, addr))
            return true;
    return false;
}

static bool vif_local_locked(struct net_namespace *ns, bool v6, const uint8_t *addr) {
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links)
        if (vif->ns == ns && vif_has_address(vif, v6, addr))
            return true;
    return false;
}

// The link whose subnet has a gateway, or NULL.
static struct net_vif *vif_reaching_locked(struct net_namespace *ns, bool v6, const uint8_t *gateway) {
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || !vif->up)
            continue;
        for (int i = 0; i < vif->n_addrs; i++)
            if (vif->addrs[i].v6 == v6 && addr_in(v6, gateway, vif->addrs[i].dst, vif->addrs[i].prefix))
                return vif;
    }
    return NULL;
}

// The address that made a route like this one: to the same place with the same
// metric, or (`any`) one that a deletion asks for.
static struct net_vif_addr *vif_connected_route_locked(struct net_namespace *ns, const struct net_vif_route *route, bool any) {
    if (route->table != NET_VIF_TABLE_MAIN)
        return NULL;
    if (!any && route->metric != (route->v6 ? NET_VIF_METRIC6_CONNECTED : 0))
        return NULL;
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || !vif->up || (any && route->oif != 0 && route->oif != vif->index))
            continue;
        for (int i = 0; i < vif->n_addrs; i++)
            if (vif->addrs[i].v6 == route->v6 && vif->addrs[i].prefix == route->prefix &&
                    addr_has_route(&vif->addrs[i]) &&
                    addr_in(route->v6, route->dst, vif->addrs[i].dst, route->prefix))
                return &vif->addrs[i];
    }
    return NULL;
}

// Can the route be added? Filled in: the link its gateway is reached through.
static int vif_route_check_locked(struct net_namespace *ns, struct net_vif_route *route) {
    uint8_t masked[16];
    addr_mask(route->v6, route->dst, route->prefix, masked);
    if (!addr_eq(route->v6, masked, route->dst)) {
        if (!route->v6)
            return _EINVAL;
        memcpy(route->dst, masked, sizeof(masked));
    }
    // The initial namespace's, out of one of the host's interfaces, which it says
    // or its gateway is behind: a way round a tun, for whatever is to go there.
    if (ns == NULL && route->type == NET_VIF_RTN_UNICAST) {
        struct net_vif *vif = route->oif != 0 ? vif_find_locked(ns, route->oif, NULL) :
            route->has_gateway ? vif_reaching_locked(ns, route->v6, route->gateway) : NULL;
        if (vif == NULL) {
            struct host_reach reach;
            char name[IF_NAMESIZE];
            if (route->oif == 0 && route->has_gateway) {
                if (!host_reaches(route->v6, route->gateway, &reach) || reach.prefix == 0)
                    return route->v6 ? _EHOSTUNREACH : _ENETUNREACH;
                route->oif = (int) reach.ifindex;
            }
            if (route->oif == 0 || host_ifname_by_index((unsigned) route->oif, name) == NULL)
                return _ENODEV;
            route->host = true;
            return 0;
        }
    }
    if (route->type != NET_VIF_RTN_UNICAST) {
        route->oif = 0;
        route->has_gateway = route->has_src = false;
        return 0;
    }
    // It has to say where: an interface of this namespace, or a gateway one of
    // its connected subnets reaches (fib_check_nh). (Or a private namespace's
    // "lo", index 1, which reaches only itself.)
    if (route->oif != 0 && !(ns != NULL && route->oif == 1)) {
        struct net_vif *vif = vif_find_locked(ns, route->oif, NULL);
        if (vif == NULL)
            return _ENODEV;
        if (!vif->up)
            return _ENETDOWN;
    }
    if (route->has_gateway && !route->onlink) {
        struct net_vif *through = vif_reaching_locked(ns, route->v6, route->gateway);
        if (through == NULL || (route->oif != 0 && route->oif != through->index))
            return route->v6 ? _EHOSTUNREACH : _ENETUNREACH;
        route->oif = through->index;
    }
    if (route->oif == 0)
        return _ENODEV;
    if (route->has_src && !vif_local_locked(ns, route->v6, route->src))
        return _EINVAL;
    return 0;
}

// Are these what a deletion asks for? (fib_metrics_match, which IPv6 has not.)
static bool metrics_asked(const struct net_vif_metrics *there, const struct net_vif_metrics *asked) {
    for (int i = 1; i <= NET_VIF_RTAX_MAX; i++)
        if (asked->value[i] != 0 && asked->value[i] != there->value[i])
            return false;
    return asked->value[NET_VIF_RTAX_CC_ALGO] == 0 || strcmp(asked->congestion, there->congestion) == 0;
}

int net_vif_route_change(struct net_namespace *ns, enum net_vif_route_how how, const struct net_vif_route *asked) {
    if (asked->prefix > (asked->v6 ? 128 : 32))
        return _EINVAL;
    struct net_vif_route route = *asked;
    route.connected = route.host = false;
    if (route.table == 0)
        route.table = NET_VIF_TABLE_MAIN;
    const bool adding = how != NET_VIF_ROUTE_DELETE;
    if (route.v6 && adding && route.metric == 0)
        route.metric = NET_VIF_METRIC6;
    lock(&vif_lock, 0);
    int err = adding ? vif_route_check_locked(ns, &route) : 0;
    // They are kept with the lower metric first, for a deletion to find.
    struct net_vif_route_entry *entry, *found = NULL, *last = NULL, *next = NULL;
    list_for_each_entry(&vif_routes, entry, links) {
        const struct net_vif_route *there = &entry->route;
        if (err != 0 || entry->ns != ns || there->table != route.table || there->v6 != route.v6 || there->prefix != route.prefix ||
                !addr_eq(route.v6, there->dst, route.dst))
            continue;
        if (adding) {
            if (there->metric > route.metric && next == NULL)
                next = entry;
            if (there->metric != route.metric)
                continue;
            if (found == NULL)
                found = entry;
            last = entry;
            // One like it in everything is not added again.
            if ((how == NET_VIF_ROUTE_APPEND || how == NET_VIF_ROUTE_PREPEND) && there->type == route.type &&
                    there->oif == route.oif && there->protocol == route.protocol &&
                    there->has_gateway == route.has_gateway && there->has_src == route.has_src &&
                    (!route.has_gateway || addr_eq(route.v6, there->gateway, route.gateway)) &&
                    (!route.has_src || addr_eq(route.v6, there->src, route.src)) &&
                    memcmp(&there->metrics, &route.metrics, sizeof(route.metrics)) == 0)
                err = _EEXIST;
        } else if ((route.metric == 0 || there->metric == route.metric) &&
                (route.oif == 0 || there->oif == route.oif) && (route.type == 0 || there->type == route.type) &&
                (route.protocol == 0 || there->protocol == route.protocol) &&
                (route.v6 || route.scope == NET_VIF_SCOPE_NOWHERE || there->scope == route.scope) &&
                (!route.has_src || (there->has_src && addr_eq(route.v6, there->src, route.src))) &&
                (!route.has_gateway || (there->has_gateway && addr_eq(route.v6, there->gateway, route.gateway))) &&
                (route.v6 || metrics_asked(&there->metrics, &route.metrics))) {
            found = entry;
            break;
        }
    }
    if (err != 0) {
        // nothing
    } else if (!adding) {
        if (found == NULL) {
            const bool scope = route.v6 || route.scope == NET_VIF_SCOPE_NOWHERE || route.scope == NET_VIF_SCOPE_LINK;
            struct net_vif_addr *of = route.has_gateway || !scope ? NULL : vif_connected_route_locked(ns, &route, true);
            if (of != NULL)
                of->route_deleted = true;
            else
                err = _ESRCH;
        } else {
            vif_tell_route_locked(NET_VIF_NEWS_ROUTE_GONE, ns, &found->route);
            list_remove(&found->links);
            free(found);
        }
    } else if ((how == NET_VIF_ROUTE_REPLACE || how == NET_VIF_ROUTE_CHANGE) && found != NULL) {
        found->route = route;
    } else if (how == NET_VIF_ROUTE_CHANGE) {
        err = _ENOENT;
    } else if (how == NET_VIF_ROUTE_ADD && (found != NULL || vif_connected_route_locked(ns, &route, false))) {
        err = _EEXIST;
    } else if ((entry = calloc(1, sizeof(*entry))) == NULL) {
        err = _ENOMEM;
    } else {
        entry->ns = ns;
        entry->route = route;
        if (found != NULL && how == NET_VIF_ROUTE_PREPEND)
            list_add_before(&found->links, &entry->links);
        else if (last != NULL)
            list_add_after(&last->links, &entry->links);
        else if (next != NULL)
            list_add_before(&next->links, &entry->links);
        else
            list_add_tail(&vif_routes, &entry->links);
    }
    if (err == 0 && adding)
        vif_tell_route_locked(NET_VIF_NEWS_ROUTE, ns, &route);
    vif_unlock_and_tell();
    return err;
}

// ---- tun and tap: the program's half is fs/tun.c ------------------------------

static struct net_vif *vif_of_tun_locked(const struct tun *tun) {
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links)
        if (vif->tun == tun)
            return vif;
    return NULL;
}

int net_vif_tun_create(struct net_namespace *ns, enum net_vif_kind kind, const char *name, struct tun *tun) {
    char own[NET_VIF_NAME_MAX] = "";
    lock(&vif_lock, 0);
    vif_expand_name_locked(ns, name[0] != '\0' ? name : kind == NET_VIF_TUN ? "tun%d" : "tap%d", own);
    int err = 0;
    struct net_vif *vif = NULL;
    if (!vif_name_ok(own) || strcmp(own, "lo") == 0)
        err = _EINVAL;
    else if (vif_find_locked(ns, 0, own) != NULL || (ns == NULL && host_ifindex_by_name(own) != 0))
        err = _EBUSY;
    else if ((vif = vif_new_locked(ns, kind, own)) == NULL)
        err = _ENOMEM;
    else {
        vif->tun = tun;
        atomic_fetch_add(&vif_tun_count, 1);
        if (kind == NET_VIF_TUN)
            memset(vif->mac, 0, sizeof(vif->mac));
    }
    if (err == 0)
        vif_tell_locked(NET_VIF_NEWS_LINK, ns, vif);
    vif_unlock_and_tell();
    net_stack_links_changed();
    return err;
}

int net_vif_tun_count(void) {
    return atomic_load(&vif_tun_count);
}

bool net_vif_tun_nth(int n, struct tun **tun, struct net_namespace **ns, struct net_vif_info *out) {
    bool found = false;
    struct net_vif *vif;
    lock(&vif_lock, 0);
    list_for_each_entry(&vifs, vif, links) {
        if (vif->tun == NULL || n-- != 0)
            continue;
        found = true;
        *tun = vif->tun;
        tun_retain(vif->tun);
        *ns = vif->ns;
        vif_info(vif, out);
        break;
    }
    unlock(&vif_lock);
    return found;
}

int net_vif_tun_where(const struct tun *tun, struct net_namespace **ns, struct net_vif_info *out) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_of_tun_locked(tun);
    if (vif != NULL) {
        *ns = vif->ns;
        vif_info(vif, out);
    }
    unlock(&vif_lock);
    return vif != NULL ? 0 : _ENODEV;
}

int net_vif_tun_find(struct net_namespace *ns, const char *name, enum net_vif_kind *kind, struct tun **tun) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, 0, name);
    if (vif != NULL) {
        *kind = vif->kind;
        *tun = vif->tun;
        if (vif->tun != NULL)
            tun_retain(vif->tun);
    }
    unlock(&vif_lock);
    return vif != NULL ? 0 : _ENODEV;
}

int net_vif_tun_info(struct tun *tun, struct net_vif_info *out) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_of_tun_locked(tun);
    if (vif != NULL)
        vif_info(vif, out);
    unlock(&vif_lock);
    return vif != NULL ? 0 : _ENODEV;
}

void net_vif_tun_delete(struct tun *tun) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_of_tun_locked(tun);
    if (vif != NULL)
        vif_free_locked(vif);
    vif_unlock_and_tell();
    net_stack_links_changed();
}

void net_vif_namespace_gone(struct net_namespace *ns) {
    if (ns == NULL)
        return;
    lock(&vif_lock, 0);
    struct net_vif_rules *rules, *next;
    list_for_each_entry_safe(&vif_rules, rules, next, links) {
        if (rules->ns == ns) {
            list_remove(&rules->links);
            free(rules);
        }
    }
    if (!net_vif_any()) {
        unlock(&vif_lock);
        return;
    }
    bool again = true;
    while (again) {
        again = false;
        struct net_vif *vif;
        list_for_each_entry(&vifs, vif, links) {
            if (vif->ns != ns)
                continue;
            if (vif->peer != NULL)
                vif_free_locked(vif->peer);
            vif_free_locked(vif);
            again = true;
            break;
        }
    }
    struct net_vif_route_entry *entry, *tmp;
    list_for_each_entry_safe(&vif_routes, entry, tmp, links) {
        if (entry->ns == ns) {
            list_remove(&entry->links);
            free(entry);
        }
    }
    // (Last: the notices of what went asked for them once more.)
    struct ns_number *number, *after;
    list_for_each_entry_safe(&ns_numbers, number, after, links) {
        if (number->of == ns || number->other == ns) {
            list_remove(&number->links);
            free(number);
        }
    }
    vif_unlock_and_tell();
    net_stack_links_changed();
}

bool net_vif_local(struct net_namespace *ns, bool v6, const uint8_t *addr) {
    if (!net_vif_any())
        return false;
    lock(&vif_lock, 0);
    bool local = vif_local_locked(ns, v6, addr);
    unlock(&vif_lock);
    return local;
}

int net_vif_local_index(struct net_namespace *ns, bool v6, const uint8_t *addr) {
    if (!net_vif_any())
        return 0;
    int index = 0;
    struct net_vif *vif;
    lock(&vif_lock, 0);
    list_for_each_entry(&vifs, vif, links) {
        for (int i = 0; vif->ns == ns && i < vif->n_addrs && index == 0; i++)
            if (vif->addrs[i].v6 == v6 && memcmp(vif->addrs[i].addr, addr, v6 ? 16 : 4) == 0)
                index = vif->index;
    }
    unlock(&vif_lock);
    return index;
}

// The address what leaves through `vif` leaves from: the one whose subnet the
// next hop is in, or else its first in the family.
//
// On IPv6 what is for the link alone leaves from a link-local address, and the rest from
// any other if there is one.
static bool vif_source(const struct net_vif *vif, bool v6, const uint8_t *dst, const uint8_t *next_hop, uint8_t *src) {
    const struct net_vif_addr *best = NULL;
    const bool link = v6 && net_is_link_scope(dst);
    int best_score = -1;
    for (int i = 0; i < vif->n_addrs; i++) {
        const struct net_vif_addr *a = &vif->addrs[i];
        const int score = a->v6 != v6 ? -1 : 2 * (!v6 || net_is_link_scope(a->addr) == link) + addr_in(v6, next_hop, a->dst, a->prefix);
        if (score > best_score) {
            best = a;
            best_score = score;
        }
    }
    // One with none of its own borrows another link's (inet_select_addr).
    struct net_vif *other;
    if (best_score < 2 && !link)
        list_for_each_entry(&vifs, other, links)
            for (int i = 0; i < other->n_addrs && best_score < 2 && other->ns == vif->ns && other->up; i++)
                if (other->addrs[i].v6 == v6 && !(v6 && net_is_link_scope(other->addrs[i].addr))) {
                    best = &other->addrs[i];
                    best_score = 2;
                }
    if (best != NULL)
        memcpy(src, best->addr, 16);
    return best != NULL;
}

bool net_vif_subnet_broadcast(struct net_namespace *ns, const uint8_t *addr) {
    bool is = false;
    struct net_vif *vif;
    if (!net_vif_any())
        return false;
    lock(&vif_lock, 0);
    list_for_each_entry(&vifs, vif, links) {
        for (int i = 0; vif->ns == ns && vif->up && i < vif->n_addrs && !is; i++) {
            const struct net_vif_addr *a = &vif->addrs[i];
            static const uint8_t none[4];
            uint8_t all[4];
            if (a->v6 || a->prefix >= 31)
                continue;
            addr4_broadcast(a, all);
            is = memcmp(addr, all, 4) == 0 || (memcmp(a->broadcast, none, 4) != 0 && memcmp(addr, a->broadcast, 4) == 0);
        }
    }
    unlock(&vif_lock);
    return is;
}

bool net_vif_source(struct net_namespace *ns, int index, bool v6, const uint8_t *to, uint8_t src[16]) {
    memset(src, 0, 16);
    if (!net_vif_any())
        return false;
    lock(&vif_lock, 0);
    const struct net_vif *vif = vif_find_locked(ns, index, NULL);
    const bool found = vif != NULL && vif_source(vif, v6, to, to, src);
    unlock(&vif_lock);
    return found;
}

// ---- which table -----------------------------------------------------------------

static const struct net_vif_rule rules_usual[] = {
    {.priority = 0, .table = NET_VIF_TABLE_LOCAL, .action = NET_VIF_FR_TO_TABLE, .protocol = 2, .suppress_prefix = -1},
    {.priority = 32766, .table = NET_VIF_TABLE_MAIN, .action = NET_VIF_FR_TO_TABLE, .protocol = 2, .suppress_prefix = -1},
    {.priority = 32767, .table = NET_VIF_TABLE_DEFAULT, .action = NET_VIF_FR_TO_TABLE, .protocol = 2, .suppress_prefix = -1},
};
// (IPv6 has no default table.)
#define RULES_USUAL(v6) ((v6) ? 2 : 3)

static struct net_vif_rules *vif_rules_locked(struct net_namespace *ns, bool v6) {
    struct net_vif_rules *rules;
    list_for_each_entry(&vif_rules, rules, links)
        if (rules->ns == ns && rules->v6 == v6)
            return rules;
    return NULL;
}

static struct net_vif_rules *vif_rules_own_locked(struct net_namespace *ns, bool v6) {
    struct net_vif_rules *rules = vif_rules_locked(ns, v6);
    if (rules != NULL || (rules = calloc(1, sizeof(*rules))) == NULL)
        return rules;
    rules->ns = ns;
    rules->v6 = v6;
    rules->count = RULES_USUAL(v6);
    memcpy(rules->rule, rules_usual, (size_t) rules->count * sizeof(rules->rule[0]));
    for (int i = 0; i < rules->count; i++)
        rules->rule[i].v6 = v6;
    list_add(&vif_rules, &rules->links);
    return rules;
}

int net_vif_rules(struct net_namespace *ns, bool v6, struct net_vif_rule *out, int max) {
    lock(&vif_lock, 0);
    const struct net_vif_rules *rules = vif_rules_locked(ns, v6);
    const int count = rules != NULL ? rules->count : RULES_USUAL(v6);
    for (int i = 0; i < count && i < max; i++) {
        out[i] = rules != NULL ? rules->rule[i] : rules_usual[i];
        out[i].v6 = v6;
    }
    unlock(&vif_lock);
    return count;
}

static bool rule_like(const struct net_vif_rule *a, const struct net_vif_rule *b) {
    return a->invert == b->invert && a->priority == b->priority && a->table == b->table && a->mark == b->mark &&
        a->mask == b->mask && a->action == b->action && a->tos == b->tos && a->src_len == b->src_len &&
        a->dst_len == b->dst_len && memcmp(a->src, b->src, 16) == 0 && memcmp(a->dst, b->dst, 16) == 0 &&
        strcmp(a->iif, b->iif) == 0 && strcmp(a->oif, b->oif) == 0 && a->suppress_prefix == b->suppress_prefix &&
        a->has_uids == b->has_uids && a->uid_from == b->uid_from && a->uid_to == b->uid_to;
}

int net_vif_rule_add(struct net_namespace *ns, const struct net_vif_rule *asked, bool any_priority, bool exclusive) {
    struct net_vif_rule rule = *asked;
    int err = 0, at = 0;
    lock(&vif_lock, 0);
    struct net_vif_rules *rules = vif_rules_own_locked(ns, rule.v6);
    if (rules == NULL) {
        unlock(&vif_lock);
        return _ENOMEM;
    }
    // One before the second there is (fib_default_rule_pref), so that they go in
    // front of the main table's, the last first.
    if (any_priority)
        rule.priority = rules->count > 1 && rules->rule[1].priority != 0 ? rules->rule[1].priority - 1 : 0;
    for (int i = 0; i < rules->count && exclusive; i++)
        if (rule_like(&rules->rule[i], &rule))
            err = _EEXIST;
    if (err == 0 && rules->count == NET_VIF_RULES_MAX)
        err = _ENOMEM;
    if (err == 0) {
        while (at < rules->count && rules->rule[at].priority <= rule.priority)
            at++;
        memmove(&rules->rule[at + 1], &rules->rule[at], (size_t) (rules->count - at) * sizeof(rule));
        rules->rule[at] = rule;
        rules->count++;
        vif_tell_rule_locked(NET_VIF_NEWS_RULE, ns, &rule);
    }
    vif_unlock_and_tell();
    return err;
}

int net_vif_rule_delete(struct net_namespace *ns, const struct net_vif_rule *asked, unsigned said) {
    int err = _ENOENT;
    lock(&vif_lock, 0);
    struct net_vif_rules *rules = vif_rules_own_locked(ns, asked->v6);
    if (rules == NULL)
        err = _ENOMEM;
    for (int i = 0; rules != NULL && i < rules->count; i++) {
        const struct net_vif_rule *r = &rules->rule[i];
        if ((asked->action != 0 && r->action != asked->action) || r->invert != asked->invert ||
                ((said & NET_VIF_SAID_PRIORITY) && r->priority != asked->priority) ||
                ((said & NET_VIF_SAID_TABLE) && r->table != asked->table) ||
                ((said & NET_VIF_SAID_MARK) && r->mark != asked->mark) ||
                ((said & NET_VIF_SAID_MASK) && r->mask != asked->mask) ||
                ((said & NET_VIF_SAID_SUPPRESS) && r->suppress_prefix != asked->suppress_prefix) ||
                ((said & NET_VIF_SAID_PROTOCOL) && r->protocol != asked->protocol) ||
                ((said & NET_VIF_SAID_UIDS) && (!r->has_uids || r->uid_from != asked->uid_from || r->uid_to != asked->uid_to)) ||
                (asked->iif[0] != '\0' && strcmp(r->iif, asked->iif) != 0) ||
                (asked->oif[0] != '\0' && strcmp(r->oif, asked->oif) != 0) ||
                (asked->tos != 0 && r->tos != asked->tos) ||
                (asked->src_len != 0 && (r->src_len != asked->src_len || memcmp(r->src, asked->src, 16) != 0)) ||
                (asked->dst_len != 0 && (r->dst_len != asked->dst_len || memcmp(r->dst, asked->dst, 16) != 0)))
            continue;
        vif_tell_rule_locked(NET_VIF_NEWS_RULE_GONE, ns, r);
        memmove(&rules->rule[i], &rules->rule[i + 1], (size_t) (rules->count - i - 1) * sizeof(*r));
        rules->count--;
        err = 0;
        break;
    }
    vif_unlock_and_tell();
    return err;
}

static bool rule_matches_locked(struct net_namespace *ns, const struct net_vif_rule *rule, const uint8_t *dst,
        const struct net_vif_ask *ask) {
    static const uint8_t none[16];
    bool match = ((ask->mark ^ rule->mark) & rule->mask) == 0 &&
        // (What is sent from here comes in at nothing, which is called "lo".)
        (rule->iif[0] == '\0' || strcmp(rule->iif, "lo") == 0) &&
        (rule->dst_len == 0 || addr_in(rule->v6, dst, rule->dst, rule->dst_len)) &&
        (rule->src_len == 0 || addr_in(rule->v6, ask->src != NULL ? ask->src : none, rule->src, rule->src_len)) &&
        (!rule->has_uids || (ask->uid >= rule->uid_from && ask->uid <= rule->uid_to));
    if (match && rule->oif[0] != '\0') {
        const struct net_vif *vif = ask->oif != 0 ? vif_find_locked(ns, ask->oif, NULL) : NULL;
        match = vif != NULL && strcmp(vif->name, rule->oif) == 0;
    }
    return match != rule->invert;
}

static void way_through_host(struct net_vif_way *way, const struct host_reach *reach) {
    const uint32_t table = way->table;
    memset(way, 0, sizeof(*way));
    way->table = table;
    way->host = true;
    way->oif = (int) reach->ifindex;
    way->protocol = 2;      // RTPROT_KERNEL
    way->has_gateway = reach->has_gateway;
    memcpy(way->gateway, reach->gateway, 16);
    static const uint8_t none[16];
    way->has_src = memcmp(reach->src, none, 16) != 0;
    memcpy(way->src, reach->src, 16);
}

// The longest prefix of a table that reaches it, and of two alike the lower
// metric: a connected subnet, or a route. (A link with no carrier routes nothing:
// its routes are dead.) *out is the link, or NULL for one that goes nowhere or is
// the host's; the result is the prefix, -1 for none, and *type what kind it is.
static int vif_table_way_locked(struct net_namespace *ns, uint32_t table, bool v6, const uint8_t *dst, int oif,
        struct net_vif_way *way, struct net_vif **out, uint8_t *type) {
    struct net_vif *best = NULL, *vif;
    int best_prefix = -1;
    const struct net_vif_route *best_route = NULL;
    memset(way, 0, sizeof(*way));
    way->table = table;
    *out = NULL;
    *type = NET_VIF_RTN_UNICAST;
    list_for_each_entry(&vifs, vif, links) {
        if (table != NET_VIF_TABLE_MAIN || vif->ns != ns || !vif_routes_up(vif) || (oif != 0 && vif->index != oif))
            continue;
        for (int i = 0; i < vif->n_addrs; i++) {
            const struct net_vif_addr *a = &vif->addrs[i];
            if (a->v6 == v6 && addr_has_route(a) && a->prefix > best_prefix && addr_in(v6, dst, a->dst, a->prefix)) {
                best = vif;
                best_prefix = a->prefix;
                uint8_t all[4] = {0};
                if (!v6)
                    addr4_broadcast(a, all);
                way->broadcast = !v6 && a->prefix < 31 && (memcmp(dst, a->broadcast, 4) == 0 || memcmp(dst, all, 4) == 0);
                way->protocol = 2;      // RTPROT_KERNEL
                way->metric = v6 ? NET_VIF_METRIC6_CONNECTED : 0;
            }
        }
    }
    struct net_vif_route_entry *entry;
    list_for_each_entry(&vif_routes, entry, links) {
        const struct net_vif_route *route = &entry->route;
        if (entry->ns != ns || route->table != table || route->v6 != v6 || (oif != 0 && route->oif != oif) || route->prefix < best_prefix ||
                (route->prefix == best_prefix && route->metric >= way->metric) || !addr_in(v6, dst, route->dst, route->prefix))
            continue;
        struct net_vif *through = route->oif != 0 && !route->host ? vif_find_locked(ns, route->oif, NULL) : NULL;
        if (route->type != NET_VIF_RTN_UNICAST || route->host || (through != NULL && vif_routes_up(through))) {
            best = through;
            best_prefix = route->prefix;
            best_route = route;
            way->broadcast = false;
            way->metric = route->metric;
            way->protocol = route->protocol;
        }
    }
    // The host has routes of its own, which are in the main table too.
    struct host_reach reach;
    if (ns == NULL && table == NET_VIF_TABLE_MAIN && (best_route == NULL || !best_route->host) &&
            oif == 0 && host_reaches(v6, dst, &reach) &&
            // (Of two alike, the one that was asked for.)
            reach.prefix >= best_prefix + (best_route != NULL)) {
        way_through_host(way, &reach);
        return reach.prefix;
    }
    if (best_prefix < 0)
        return -1;
    if (best_route != NULL && (best_route->host || best_route->type != NET_VIF_RTN_UNICAST)) {
        way->host = best_route->host;
        *type = best_route->type;
        if (!way->host)
            return best_prefix;
    }
    way->oif = best != NULL ? best->index : best_route->oif;
    if (best_route != NULL)
        way->metrics = best_route->metrics;
    if (best_route != NULL && best_route->has_gateway) {
        way->has_gateway = true;
        memcpy(way->gateway, best_route->gateway, 16);
    }
    if (best_route != NULL && best_route->has_src) {
        way->has_src = true;
        memcpy(way->src, best_route->src, 16);
    } else if (best != NULL) {
        way->has_src = vif_source(best, v6, dst, way->has_gateway ? way->gateway : dst, way->src);
    }
    *out = best;
    return best_prefix;
}

// *out is the link, NULL for the namespace itself (or the host).
static int vif_way_locked(struct net_namespace *ns, bool v6, const uint8_t *dst, const struct net_vif_ask *ask,
        struct net_vif_way *way, struct net_vif **out) {
    static const struct net_vif_ask anything;
    static const uint8_t loopback6[16] = {[15] = 1};
    if (ask == NULL)
        ask = &anything;
    memset(way, 0, sizeof(*way));
    *out = NULL;
    // (A link-local address is somebody's on the link that was said.)
    const struct net_vif *said = v6 && ask->oif != 0 && net_is_link_scope(dst) ? vif_find_locked(ns, ask->oif, NULL) : NULL;
    if (said == NULL && ns != NULL && v6 && ask->oif != 0 && net_is_link_scope(dst))
        return _ENETUNREACH;
    if (said != NULL ? vif_has_address(said, v6, dst) : vif_local_locked(ns, v6, dst)) {
        way->local = true;
        way->table = NET_VIF_TABLE_LOCAL;
        memcpy(way->src, dst, 16);
        way->has_src = true;
        return 0;
    }
    struct host_reach reach;
    // A group, everybody, and the loopback are the host's own business.
    if (ns == NULL && (v6 ? dst[0] == 0xff || memcmp(dst, loopback6, 16) == 0 : dst[0] >= 224 || dst[0] == 127 || dst[0] == 0) &&
            (ask->oif == 0 || vif_find_locked(ns, ask->oif, NULL) == NULL)) {
        way->host = true;
        way->table = NET_VIF_TABLE_LOCAL;
        return 0;
    }
    if (ns == NULL && host_reaches(v6, dst, &reach) && reach.own) {
        way_through_host(way, &reach);
        way->local = true;
        way->table = NET_VIF_TABLE_LOCAL;
        return 0;
    }
    const struct net_vif_rules *rules = vif_rules_locked(ns, v6);
    const struct net_vif_rule *rule = rules != NULL ? rules->rule : rules_usual;
    for (int n = rules != NULL ? rules->count : RULES_USUAL(v6); n > 0; n--, rule++) {
        if (!rule_matches_locked(ns, rule, dst, ask))
            continue;
        uint8_t type = rule->action;
        if (type == NET_VIF_FR_TO_TABLE) {
            int prefix = vif_table_way_locked(ns, rule->table, v6, dst, ask->oif, way, out, &type);
            if (prefix < 0 || type == NET_VIF_RTN_THROW || prefix <= rule->suppress_prefix)
                continue;
        }
        if (type == NET_VIF_RTN_UNICAST)
            return 0;
        *out = NULL;
        return type == NET_VIF_RTN_BLACKHOLE ? _EINVAL : type == NET_VIF_RTN_PROHIBIT ? _EACCES :
            type == NET_VIF_RTN_UNREACHABLE && rules != NULL && rule->action == type ? _ENETUNREACH : _EHOSTUNREACH;
    }
    // A socket kept to one link sends out of it whatever the routes say.
    memset(way, 0, sizeof(*way));
    struct net_vif *only = ask->oif != 0 ? vif_find_locked(ns, ask->oif, NULL) : NULL;
    *out = NULL;
    if (only == NULL || !vif_routes_up(only)) {
        // (The host says so itself, of what is to leave by it.)
        way->host = ns == NULL && only == NULL;
        return _ENETUNREACH;
    }
    way->table = NET_VIF_TABLE_MAIN;
    way->oif = only->index;
    way->has_src = vif_source(only, v6, dst, dst, way->src);
    *out = only;
    return 0;
}

int net_vif_way(struct net_namespace *ns, bool v6, const uint8_t *dst, const struct net_vif_ask *ask, struct net_vif_way *way) {
    memset(way, 0, sizeof(*way));
    if (ns != NULL && !net_vif_any())
        return _ENETUNREACH;
    struct net_vif *vif;
    lock(&vif_lock, 0);
    int err = vif_way_locked(ns, v6, dst, ask, way, &vif);
    unlock(&vif_lock);
    return err;
}

// Where what goes out by `out` to the neighbour `at` comes in: the link there, or
// NULL when nobody next to it has the address. Across a veth, and a bridge that the
// far end is a port of: at the bridge itself, or by another port across the veth
// that is behind it.
static struct net_vif *vif_neighbour_locked(const struct net_vif *out, bool v6, const uint8_t *at) {
    struct net_vif *bridge = (struct net_vif *) out, *port;
    const struct net_vif *from = NULL;
    if (out->kind == NET_VIF_VETH) {
        struct net_vif *peer = out->peer;
        if (peer == NULL || !peer->up)
            return NULL;
        if (peer->master == NULL)
            return vif_local_locked(peer->ns, v6, at) ? peer : NULL;
        from = peer;
        bridge = peer->master;
        if (port_state(peer) != NET_BRPORT_FORWARDING)
            return NULL;
        if (vif_local_locked(bridge->ns, v6, at))
            return bridge;
    } else if (out->kind != NET_VIF_BRIDGE) {
        return NULL;
    }
    list_for_each_entry(&vifs, port, links)
        if (port->master == bridge && port != from && port_passes(from, port) && port->peer != NULL && port->peer->master == NULL &&
                vif_local_locked(port->peer->ns, v6, at))
            return port->peer;
    return NULL;
}

int net_vif_hop(struct net_namespace *ns, bool v6, const uint8_t *dst, const struct net_vif_ask *ask, struct net_vif_hop *hop) {
    struct net_vif *out = NULL;
    memset(hop, 0, sizeof(*hop));
    if (ns != NULL && !net_vif_any())
        return _ENETUNREACH;
    lock(&vif_lock, 0);
    int err = vif_way_locked(ns, v6, dst, ask, &hop->way, &out);
    if (err == 0 && hop->way.local) {
        hop->kind = NET_VIF_HOP_HERE;
    } else if (err == 0 && hop->way.host) {
        hop->kind = NET_VIF_HOP_HOST;
        hop->out = hop->way.oif;
        char name[IF_NAMESIZE];
        if (hop->out != 0 && host_ifname_by_index((unsigned) hop->out, name) != NULL)
            snprintf(hop->out_name, sizeof(hop->out_name), "%s", name);
    } else if (err == 0 && out != NULL) {
        const uint8_t *at = hop->way.has_gateway ? hop->way.gateway : dst;
        hop->out = out->index;
        memcpy(hop->out_name, out->name, sizeof(hop->out_name));
        struct net_vif *in = out->tun == NULL ? vif_neighbour_locked(out, v6, at) : NULL;
        hop->kind = out->tun != NULL ? NET_VIF_HOP_TUN : in != NULL ? NET_VIF_HOP_NEXT : NET_VIF_HOP_NOBODY;
        if (in != NULL) {
            hop->to = in->ns;
            hop->in = in->index;
            memcpy(hop->in_name, in->name, sizeof(hop->in_name));
            hop->to_forwards = in->conf[v6 ? NET_VIF_CONF6_FORWARDING : NET_VIF_CONF4_FORWARDING] != 0;
        }
    } else if (err == 0) {
        err = _ENETUNREACH;
    }
    hop->has_src = hop->way.has_src;
    memcpy(hop->src, hop->way.src, 16);
    unlock(&vif_lock);
    return err;
}

// ---- frames ---------------------------------------------------------------------

// The links a frame passes, in the order it does.
struct vif_passed {
    struct net_namespace *ns;
    struct net_vif_info vif;
    bool leaving;
    bool ends;          // it is a namespace's own, and no port's
};
struct vif_passage {
    struct vif_passed *at;
    int count, room;
};

static void vif_passes_locked(struct vif_passage *way, const struct net_vif *vif, bool leaving) {
    if (way->count == way->room) {
        const int room = way->room == 0 ? 8 : way->room * 2;
        struct vif_passed *more = realloc(way->at, (size_t) room * sizeof(*more));
        if (more == NULL)
            return;
        way->at = more;
        way->room = room;
    }
    struct vif_passed *at = &way->at[way->count++];
    vif_info(vif, &at->vif);
    at->ns = vif->ns;
    at->leaving = leaving;
    at->ends = !leaving && vif->master == NULL;
}

static bool mac_eq(const uint8_t *one, const uint8_t *other) {
    return memcmp(one, other, 6) == 0;
}

// Is the hardware address behind this port of a bridge?
static bool vif_behind_locked(const struct net_vif *port, const uint8_t *mac) {
    return port->peer != NULL && mac_eq(port->peer->mac, mac);
}

// Out of a bridge by its ports, but for the one it came in by: by the one that whom it
// is for is behind, and by all when it is for many or nobody known.
static void vif_flood_locked(struct vif_passage *way, const struct net_vif *bridge, const struct net_vif *but, const uint8_t *to) {
    struct net_vif *port, *only = NULL;
    static const uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const int flood = mac_eq(to, all) ? NET_BRPORT_BCAST_FLOOD : to[0] & 1 ? NET_BRPORT_MCAST_FLOOD : NET_BRPORT_UNICAST_FLOOD;
    list_for_each_entry(&vifs, port, links)
        if (!(to[0] & 1) && port->master == bridge && vif_behind_locked(port, to))
            only = port;
    list_for_each_entry(&vifs, port, links) {
        if (port->master != bridge || !port_passes(but, port) || (only != NULL ? port != only : !port->port.of[flood]))
            continue;
        vif_passes_locked(way, port, true);
        if (port->peer != NULL && port->peer->up)
            vif_passes_locked(way, port->peer, false);
    }
}

// Who has an address is asked by broadcast, and answered by whoever has it on any link.
static void vif_arp(const struct vif_passed *at, const uint8_t *frame, size_t len) {
    static const uint8_t ask[8] = {0, 1, 8, 0, 6, 4, 0, 1};
    const uint8_t *arp = frame + 14;
    if (len < 14 + 28 || frame[12] != 8 || frame[13] != 6 || memcmp(arp, ask, sizeof(ask)) != 0 ||
            !net_vif_local(at->ns, false, arp + 24))
        return;
    uint8_t answer[14 + 28];
    memcpy(answer, arp + 8, 6);
    memcpy(answer + 6, at->vif.mac, 6);
    memcpy(answer + 12, frame + 12, 2);
    memcpy(answer + 14, ask, 7);
    answer[21] = 2;
    memcpy(answer + 22, at->vif.mac, 6);
    memcpy(answer + 28, arp + 24, 4);
    memcpy(answer + 32, arp + 8, 10);
    net_vif_frame(at->ns, at->vif.index, answer, sizeof(answer), NULL);
}

static void vif_frame(struct net_namespace *ns, int index, const uint8_t *frame, size_t len, const struct fd *from, bool arrives) {
    struct vif_passage way = {0};
    if (len < 14)
        return;
    lock(&vif_lock, 0);
    struct net_vif *out = vif_find_locked(ns, index, NULL);
    if (out != NULL && out->up && out->tun == NULL) {
        vif_passes_locked(&way, out, true);
        struct net_vif *peer = out->kind == NET_VIF_VETH ? out->peer : NULL;
        if (peer != NULL && peer->up) {
            vif_passes_locked(&way, peer, false);
            struct net_vif *bridge = peer->master;
            if (bridge != NULL && port_state(peer) == NET_BRPORT_FORWARDING) {
                const bool own = mac_eq(bridge->mac, frame);
                if (own || (frame[0] & 1))
                    vif_passes_locked(&way, bridge, false);
                if (!own)
                    vif_flood_locked(&way, bridge, peer, frame);
            }
        } else if (out->kind == NET_VIF_BRIDGE) {
            vif_flood_locked(&way, out, NULL, frame);
        }
    }
    unlock(&vif_lock);
    // (With no lock held: who hears of it may answer.)
    for (int i = 0; i < way.count; i++)
        net_packet_seen(way.at[i].ns, &way.at[i].vif, frame, len, way.at[i].leaving, i == 0 ? from : NULL);
    for (int i = 0; i < way.count && arrives; i++) {
        if (way.at[i].ends && ((frame[0] & 1) || mac_eq(way.at[i].vif.mac, frame))) {
            vif_arp(&way.at[i], frame, len);
            net_stack_frame_in(way.at[i].ns, way.at[i].vif.index, frame, len);
        }
    }
    free(way.at);
}

void net_vif_frame(struct net_namespace *ns, int index, const uint8_t *frame, size_t len, const struct fd *from) {
    vif_frame(ns, index, frame, len, from, true);
}

void net_vif_frame_shown(struct net_namespace *ns, int index, const uint8_t *frame, size_t len) {
    vif_frame(ns, index, frame, len, NULL, false);
}

// ---- a saved session ------------------------------------------------------------
//
// The machine's own network, and each private one that goes with the session
// (kernel/ns_ckpt.h).

struct vif_saved {
    uint64_t ns, peer_ns;
    int32_t index, kind, up, disable_ipv6, n_addrs, peer, master, conf[NET_VIF_CONFS];
    uint32_t mtu;
    char name[NET_VIF_NAME_MAX];
    uint8_t mac[6];
    uint8_t mac_set, id_known, ready;
    uint16_t port_no;
    struct net_bridge_conf bridge;
    struct net_bridge_port_conf port;
    struct tun_saved tun;
};

// (A veth that leads to a namespace left behind is not: its far end is not there again.)
static bool vif_ns_saved(const struct net_namespace *ns) {
    return ns == NULL || ckpt_ns_net_saved(ns);
}
static bool vif_is_saved(const struct net_vif *vif) {
    return vif_ns_saved(vif->ns) && (vif->peer == NULL || vif_ns_saved(vif->peer->ns));
}
static uint64_t vif_ns_number(const struct net_namespace *ns) {
    return ns != NULL ? ns->inode : 0;
}

int net_vif_ckpt_save(char **data, size_t *size) {
    struct ckpt_blob blob = {0};
    struct net_vif *vif;
    struct net_vif_route_entry *route;
    struct net_vif_rules *rules;
    uint32_t links = 0, routes = 0, sets = 0;
    lock(&vif_lock, 0);
    list_for_each_entry(&vifs, vif, links)
        links += vif_is_saved(vif);
    list_for_each_entry(&vif_routes, route, links)
        routes += vif_ns_saved(route->ns);
    list_for_each_entry(&vif_rules, rules, links)
        sets += vif_ns_saved(rules->ns);
    if (links + routes + sets != 0) {
        ckpt_blob_put(&blob, &links, sizeof(links));
        list_for_each_entry(&vifs, vif, links) {
            if (!vif_is_saved(vif))
                continue;
            struct vif_saved saved = {.ns = vif_ns_number(vif->ns),
                .peer_ns = vif->peer != NULL ? vif_ns_number(vif->peer->ns) : 0, .index = vif->index, .kind = vif->kind, .up = vif->up,
                .disable_ipv6 = vif->disable_ipv6, .n_addrs = vif->n_addrs, .mtu = vif->mtu,
                .mac_set = vif->mac_set, .id_known = vif->id_known, .ready = vif->ready, .port_no = vif->port_no, .bridge = vif->bridge, .port = vif->port,
                .peer = vif->peer != NULL ? vif->peer->index : 0, .master = vif->master != NULL ? vif->master->index : 0};
            memcpy(saved.conf, vif->conf, sizeof(saved.conf));
            memcpy(saved.name, vif->name, sizeof(saved.name));
            memcpy(saved.mac, vif->mac, sizeof(saved.mac));
            if (vif->tun != NULL)
                tun_ckpt_get(vif->tun, &saved.tun);
            ckpt_blob_put(&blob, &saved, sizeof(saved));
            ckpt_blob_put(&blob, vif->addrs, (size_t) vif->n_addrs * sizeof(vif->addrs[0]));
        }
        ckpt_blob_put(&blob, &routes, sizeof(routes));
        list_for_each_entry(&vif_routes, route, links)
            if (vif_ns_saved(route->ns)) {
                const uint64_t ns = vif_ns_number(route->ns);
                ckpt_blob_put(&blob, &ns, sizeof(ns));
                ckpt_blob_put(&blob, &route->route, sizeof(route->route));
            }
        ckpt_blob_put(&blob, &sets, sizeof(sets));
        list_for_each_entry(&vif_rules, rules, links)
            if (vif_ns_saved(rules->ns)) {
                const uint64_t ns = vif_ns_number(rules->ns);
                ckpt_blob_put(&blob, &ns, sizeof(ns));
                const int32_t head[2] = {rules->v6, rules->count};
                ckpt_blob_put(&blob, head, sizeof(head));
                ckpt_blob_put(&blob, rules->rule, (size_t) rules->count * sizeof(rules->rule[0]));
            }
    }
    unlock(&vif_lock);
    if (blob.failed) {
        free(blob.buf);
        return _ENOMEM;
    }
    *data = blob.buf;
    *size = blob.len;
    return 0;
}

static int vif_ckpt_link_locked(struct ckpt_blob_rd *in) {
    struct vif_saved saved;
    struct net_vif_addr addrs[NET_VIF_MAX_ADDRS];
    ckpt_blob_get(in, &saved, sizeof(saved));
    struct net_namespace *ns, *peer_ns;
    if (in->bad || !ckpt_ns_net(saved.ns, &ns) || !ckpt_ns_net(saved.peer_ns, &peer_ns) ||
            saved.n_addrs < 0 || saved.n_addrs > NET_VIF_MAX_ADDRS || saved.index < (ns == NULL ? VIF_FIRST_IN_MAIN : 1) ||
            saved.kind < NET_VIF_VETH || saved.kind > NET_VIF_BRIDGE || vif_find_locked(ns, saved.index, NULL) != NULL)
        return _EINVAL;
    ckpt_blob_get(in, addrs, (size_t) saved.n_addrs * sizeof(addrs[0]));
    if (in->bad)
        return _EINVAL;
    saved.name[sizeof(saved.name) - 1] = '\0';
    const bool is_tun = saved.kind == NET_VIF_TUN || saved.kind == NET_VIF_TAP;
    struct tun *tun = is_tun ? tun_ckpt_new(&saved.tun) : NULL;
    struct net_vif *vif = is_tun && tun == NULL ? NULL : vif_new_locked(ns, (enum net_vif_kind) saved.kind, saved.name);
    if (vif == NULL) {
        if (tun != NULL)
            tun_unref(tun);
        return _ENOMEM;
    }
    vif->index = saved.index;
    vif->up = saved.up != 0;
    vif->disable_ipv6 = saved.disable_ipv6;
    vif->mtu = saved.mtu;
    memcpy(vif->mac, saved.mac, sizeof(vif->mac));
    vif->mac_set = saved.mac_set != 0;
    vif->id_known = saved.id_known != 0;
    vif->ready = saved.ready != 0;
    vif->port_no = saved.port_no;
    vif->bridge = saved.bridge;
    vif->port = saved.port;
    vif->n_addrs = saved.n_addrs;
    memcpy(vif->addrs, addrs, (size_t) saved.n_addrs * sizeof(addrs[0]));
    memcpy(vif->conf, saved.conf, sizeof(vif->conf));
    // (The second of a pair, or of a bridge and its port, finds the first. Only one that
    // says the same of it, and a bridge is no port: what was saved may be damaged.)
    struct net_vif *other = saved.peer != 0 ? vif_find_locked(peer_ns, saved.peer, NULL) : NULL;
    if (other != NULL && other != vif && other->kind == NET_VIF_VETH && vif->kind == NET_VIF_VETH && other->peer == NULL &&
            other->saved_peer == vif->index && other->saved_peer_ns == ns) {
        vif->peer = other;
        other->peer = vif;
    }
    vif->saved_peer = saved.peer;
    vif->saved_peer_ns = peer_ns;
    vif->saved_master = vif->kind != NET_VIF_BRIDGE && vif->kind != NET_VIF_TUN ? saved.master : 0;
    list_for_each_entry(&vifs, other, links) {
        if (other->ns != ns)
            continue;
        if (other->saved_master == vif->index && vif->kind == NET_VIF_BRIDGE)
            other->master = vif;
        if (vif->saved_master == other->index && other->kind == NET_VIF_BRIDGE)
            vif->master = other;
    }
    if (tun != NULL) {
        vif->tun = tun;
        atomic_fetch_add(&vif_tun_count, 1);
        tun_link_up(tun, vif->up);
    }
    return 0;
}

int net_vif_ckpt_restore(const char *data, size_t size) {
    if (size == 0)
        return 0;
    struct ckpt_blob_rd in = {.p = data, .left = size};
    uint32_t links = 0, routes = 0, sets = 0;
    int err = 0;
    lock(&vif_lock, 0);
    ckpt_blob_get(&in, &links, sizeof(links));
    for (uint32_t i = 0; err == 0 && !in.bad && i < links; i++)
        err = vif_ckpt_link_locked(&in);
    ckpt_blob_get(&in, &routes, sizeof(routes));
    for (uint32_t i = 0; err == 0 && !in.bad && i < routes; i++) {
        struct net_vif_route_entry *entry = calloc(1, sizeof(*entry));
        uint64_t ns = 0;
        ckpt_blob_get(&in, &ns, sizeof(ns));
        if (entry == NULL || !ckpt_ns_net(ns, &entry->ns)) {
            err = entry == NULL ? _ENOMEM : _EINVAL;
            free(entry);
            break;
        }
        ckpt_blob_get(&in, &entry->route, sizeof(entry->route));
        list_add_tail(&vif_routes, &entry->links);
    }
    ckpt_blob_get(&in, &sets, sizeof(sets));
    for (uint32_t i = 0; err == 0 && !in.bad && i < sets; i++) {
        int32_t head[2] = {0};
        uint64_t ns = 0;
        ckpt_blob_get(&in, &ns, sizeof(ns));
        ckpt_blob_get(&in, head, sizeof(head));
        struct net_vif_rules *rules = calloc(1, sizeof(*rules));
        if (rules == NULL || in.bad || !ckpt_ns_net(ns, &rules->ns) || head[1] < 0 || head[1] > NET_VIF_RULES_MAX) {
            free(rules);
            err = rules == NULL ? _ENOMEM : _EINVAL;
            break;
        }
        rules->v6 = head[0] != 0;
        rules->count = head[1];
        ckpt_blob_get(&in, rules->rule, (size_t) rules->count * sizeof(rules->rule[0]));
        list_add_tail(&vif_rules, &rules->links);
    }
    if (err == 0 && in.bad)
        err = _EINVAL;
    unlock(&vif_lock);
    net_stack_links_changed();
    return err;
}

// The restore failed, and what comes next is a boot.
void net_vif_ckpt_undo(void) {
    struct net_vif_route_entry *route, *next_route;
    struct net_vif_rules *rules, *next_rules;
    lock(&vif_lock, 0);
    list_for_each_entry_safe(&vif_routes, route, next_route, links)
        if (route->ns == NULL) {
            list_remove(&route->links);
            free(route);
        }
    list_for_each_entry_safe(&vif_rules, rules, next_rules, links)
        if (rules->ns == NULL) {
            list_remove(&rules->links);
            free(rules);
        }
    unlock(&vif_lock);
    int index;
    while ((index = net_vif_after(NULL, 0)) != 0 && net_vif_delete(NULL, index) == 0)
        ;
}
