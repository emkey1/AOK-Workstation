// Virtual network interfaces: see fs/net_vif.h.

#include <arpa/inet.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/errno.h"
#include "util/list.h"
#include "util/sync.h"
#include "fs/net_stack.h"
#include "fs/net_vif.h"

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
    struct tun *tun;            // a tun's or tap's. Owns a reference.
    int n_addrs;
    struct net_vif_addr addrs[NET_VIF_MAX_ADDRS];
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
};

struct net_vif_route_entry {
    struct list links;
    struct net_namespace *ns;
    struct net_vif_route route;
};

static lock_t vif_lock = LOCK_INITIALIZER;
static struct list vifs = LIST_INITIALIZER(vifs);
static struct list vif_routes = LIST_INITIALIZER(vif_routes);
static atomic_int vif_count, vif_tun_count;

bool net_vif_any(void) {
    return atomic_load_explicit(&vif_count, memory_order_relaxed) != 0;
}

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
    int index = ns == NULL ? 4096 : 2;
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

static void vif_make_name_locked(struct net_namespace *ns, const char *base, char *out) {
    for (int n = 0; n < 10000; n++) {
        snprintf(out, NET_VIF_NAME_MAX, "%s%d", base, n);
        if (vif_find_locked(ns, 0, out) == NULL)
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
    vif_random_mac(vif->mac);
    list_add_tail(&vifs, &vif->links);
    atomic_fetch_add(&vif_count, 1);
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

static void vif_free_locked(struct net_vif *vif) {
    vif_routes_drop_locked(vif->ns, vif->index, -1, NULL);
    list_remove(&vif->links);
    atomic_fetch_sub(&vif_count, 1);
    if (vif->tun != NULL) {
        atomic_fetch_sub(&vif_tun_count, 1);
        tun_link_gone(vif->tun);
    }
    free(vif);
}

// Up with a carrier: a veth's peer up too, a tun held by a program.
static bool vif_lower_up(const struct net_vif *vif) {
    if (vif->tun != NULL)
        return vif->up && tun_carrier(vif->tun);
    return vif->up && (vif->kind != NET_VIF_VETH || (vif->peer != NULL && vif->peer->up));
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
    }
    out->n_addrs = vif->n_addrs;
    memcpy(out->addrs, vif->addrs, sizeof(out->addrs));
    out->rx_packets = vif->rx_packets;
    out->rx_bytes = vif->rx_bytes;
    out->tx_packets = vif->tx_packets;
    out->tx_bytes = vif->tx_bytes;
    static const char *const names[] = {[NET_VIF_VETH] = "veth", [NET_VIF_DUMMY] = "dummy",
                                        [NET_VIF_TUN] = "tun", [NET_VIF_TAP] = "tun"};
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

int net_vif_routes(struct net_namespace *ns, struct net_vif_route *out, int max) {
    if (!net_vif_any())
        return 0;
    int count = 0;
    lock(&vif_lock, 0);
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || !vif->up)
            continue;
        for (int i = 0; i < vif->n_addrs; i++) {
            if (!addr_has_route(&vif->addrs[i]) || net_vif_addr_secondary(vif->addrs, i))
                continue;
            if (out != NULL && count < max) {
                struct net_vif_route *route = &out[count];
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
            }
            count++;
        }
    }
    struct net_vif_route_entry *entry;
    list_for_each_entry(&vif_routes, entry, links) {
        if (entry->ns != ns)
            continue;
        if (out != NULL && count < max)
            out[count] = entry->route;
        count++;
    }
    unlock(&vif_lock);
    if (out != NULL)
        routes_sort(out, count < max ? count : max);
    return count;
}

int net_vif_create(struct net_namespace *ns, enum net_vif_kind kind, const char *name,
        const char *peer_name, struct net_namespace *peer_ns) {
    if (kind != NET_VIF_VETH && kind != NET_VIF_DUMMY)
        return _EOPNOTSUPP;
    lock(&vif_lock, 0);
    char own[NET_VIF_NAME_MAX], other[NET_VIF_NAME_MAX];
    if (name != NULL && name[0] != '\0')
        snprintf(own, sizeof(own), "%s", name);
    else
        vif_make_name_locked(ns, kind == NET_VIF_VETH ? "veth" : "dummy", own);
    if (!vif_name_ok(own)) {
        unlock(&vif_lock);
        return _EINVAL;
    }
    if (vif_find_locked(ns, 0, own) != NULL) {
        unlock(&vif_lock);
        return _EEXIST;
    }
    if (kind == NET_VIF_VETH) {
        if (peer_name != NULL && peer_name[0] != '\0') {
            snprintf(other, sizeof(other), "%s", peer_name);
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
        if (vif_find_locked(peer_ns, 0, other) != NULL || (peer_ns == ns && strcmp(other, own) == 0)) {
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
    unlock(&vif_lock);
    return 0;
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
    unlock(&vif_lock);
    net_stack_links_changed();
    return 0;
}

int net_vif_change(struct net_namespace *ns, int index, const struct net_vif_change *change) {
    lock(&vif_lock, 0);
    struct net_vif *vif = vif_find_locked(ns, index, NULL);
    if (vif == NULL) {
        unlock(&vif_lock);
        return _ENODEV;
    }
    struct net_namespace *where = change->move ? change->to_ns : ns;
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
    if (clash != NULL && clash != vif) {
        unlock(&vif_lock);
        return _EEXIST;
    }
    if (change->mtu != 0 && (change->mtu < 68 || change->mtu > 65535)) {
        unlock(&vif_lock);
        return _EINVAL;
    }
    snprintf(vif->name, sizeof(vif->name), "%s", name);
    if (change->mtu != 0)
        vif->mtu = change->mtu;
    if (change->mac != NULL)
        memcpy(vif->mac, change->mac, 6);
    if (change->move && change->to_ns != ns) {
        // Into another namespace it goes down, without its addresses and
        // routes, as on Linux; it keeps its index if that is free there.
        vif_routes_drop_locked(ns, vif->index, -1, NULL);
        vif->up = false;
        vif->n_addrs = 0;
        int old_index = vif->index;
        vif->ns = change->to_ns;
        vif->index = 0;
        struct net_vif *other;
        bool free_there = true;
        list_for_each_entry(&vifs, other, links)
            if (other != vif && other->ns == change->to_ns && other->index == old_index)
                free_there = false;
        if ((change->to_ns == NULL && old_index < 4096) || (change->to_ns != NULL && old_index < 2))
            free_there = false;
        vif->index = free_there ? old_index : vif_next_index_locked(change->to_ns);
    } else if (change->up >= 0) {
        const bool was_up = vif->up;
        vif->up = change->up != 0;
        if (was_up && !vif->up) {
            // Its routes go with it, and its IPv6 addresses (addrconf_ifdown).
            vif_routes_drop_locked(ns, vif->index, -1, NULL);
            int kept = 0;
            for (int i = 0; i < vif->n_addrs; i++)
                if (!vif->addrs[i].v6)
                    vif->addrs[kept++] = vif->addrs[i];
            vif->n_addrs = kept;
        }
        for (int i = 0; i < vif->n_addrs && !was_up; i++)
            vif->addrs[i].route_deleted = false;
    }
    if (vif->tun != NULL)
        tun_link_up(vif->tun, vif->up);
    unlock(&vif_lock);
    net_stack_links_changed();
    return 0;
}

// An address goes, with the routes that leave from it; and with a link's last IPv4
// one, all its IPv4 routes (fib_inetaddr_event).
static void vif_address_drop_locked(struct net_vif *vif, int which) {
    const struct net_vif_addr gone = vif->addrs[which];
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
        else if (vif->n_addrs == NET_VIF_MAX_ADDRS)
            err = _ENOSPC;
        else
            vif->addrs[vif->n_addrs++] = *addr;
    } else if (found < 0) {
        err = _EADDRNOTAVAIL;
    } else {
        // (In order, for the first of a subnet is its primary one.)
        vif_address_drop_locked(vif, found);
    }
    unlock(&vif_lock);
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
    unlock(&vif_lock);
    net_stack_links_changed();
    return err;
}

static bool vif_local_locked(struct net_namespace *ns, bool v6, const uint8_t *addr) {
    struct net_vif *vif;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || !vif->up)
            continue;
        for (int i = 0; i < vif->n_addrs; i++)
            if (vif->addrs[i].v6 == v6 && addr_eq(v6, vif->addrs[i].addr, addr))
                return true;
    }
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

int net_vif_route_change(struct net_namespace *ns, enum net_vif_route_how how, const struct net_vif_route *asked) {
    if (asked->prefix > (asked->v6 ? 128 : 32))
        return _EINVAL;
    struct net_vif_route route = *asked;
    route.connected = false;
    const bool adding = how != NET_VIF_ROUTE_DELETE;
    if (route.v6 && adding && route.metric == 0)
        route.metric = NET_VIF_METRIC6;
    lock(&vif_lock, 0);
    int err = adding ? vif_route_check_locked(ns, &route) : 0;
    // They are kept with the lower metric first, for a deletion to find.
    struct net_vif_route_entry *entry, *found = NULL, *last = NULL, *next = NULL;
    list_for_each_entry(&vif_routes, entry, links) {
        const struct net_vif_route *there = &entry->route;
        if (err != 0 || entry->ns != ns || there->v6 != route.v6 || there->prefix != route.prefix ||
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
                    (!route.has_src || addr_eq(route.v6, there->src, route.src)))
                err = _EEXIST;
        } else if ((route.metric == 0 || there->metric == route.metric) &&
                (route.oif == 0 || there->oif == route.oif) &&
                (route.protocol == 0 || there->protocol == route.protocol) &&
                (!route.has_src || (there->has_src && addr_eq(route.v6, there->src, route.src))) &&
                (!route.has_gateway || (there->has_gateway && addr_eq(route.v6, there->gateway, route.gateway)))) {
            found = entry;
            break;
        }
    }
    if (err != 0) {
        // nothing
    } else if (!adding) {
        if (found == NULL) {
            struct net_vif_addr *of = route.has_gateway ? NULL : vif_connected_route_locked(ns, &route, true);
            if (of != NULL)
                of->route_deleted = true;
            else
                err = _ESRCH;
        } else {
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
    unlock(&vif_lock);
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
    struct net_vif *vif;
    if (!vif_name_ok(own) || strcmp(own, "lo") == 0)
        err = _EINVAL;
    else if (vif_find_locked(ns, 0, own) != NULL)
        err = _EBUSY;
    else if ((vif = vif_new_locked(ns, kind, own)) == NULL)
        err = _ENOMEM;
    else {
        vif->tun = tun;
        atomic_fetch_add(&vif_tun_count, 1);
        if (kind == NET_VIF_TUN)
            memset(vif->mac, 0, sizeof(vif->mac));
    }
    unlock(&vif_lock);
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
    unlock(&vif_lock);
    net_stack_links_changed();
}

void net_vif_namespace_gone(struct net_namespace *ns) {
    if (ns == NULL || !net_vif_any())
        return;
    lock(&vif_lock, 0);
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
    unlock(&vif_lock);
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
static bool vif_source(const struct net_vif *vif, bool v6, const uint8_t *next_hop, uint8_t *src) {
    const struct net_vif_addr *best = NULL;
    for (int i = 0; i < vif->n_addrs; i++) {
        const struct net_vif_addr *a = &vif->addrs[i];
        if (a->v6 == v6 && (best == NULL || (addr_in(v6, next_hop, a->dst, a->prefix) &&
                !addr_in(v6, next_hop, best->dst, best->prefix))))
            best = a;
    }
    // One with none of its own borrows another link's (inet_select_addr).
    struct net_vif *other;
    if (best == NULL)
        list_for_each_entry(&vifs, other, links)
            for (int i = 0; i < other->n_addrs && best == NULL && other->ns == vif->ns && other->up; i++)
                if (other->addrs[i].v6 == v6)
                    best = &other->addrs[i];
    if (best != NULL)
        memcpy(src, best->addr, 16);
    return best != NULL;
}

// The longest prefix that reaches it, and of two alike the lower metric: a
// connected subnet, or a route. (A link with no carrier routes nothing: its
// routes are dead.) *out is the link, NULL for the namespace itself.
static int vif_way_locked(struct net_namespace *ns, bool v6, const uint8_t *dst, int oif,
        struct net_vif_way *way, struct net_vif **out) {
    memset(way, 0, sizeof(*way));
    *out = NULL;
    if (vif_local_locked(ns, v6, dst)) {
        way->local = true;
        memcpy(way->src, dst, 16);
        way->has_src = true;
        return 0;
    }
    struct net_vif *best = NULL, *vif;
    int best_prefix = -1;
    const struct net_vif_route *best_route = NULL;
    list_for_each_entry(&vifs, vif, links) {
        if (vif->ns != ns || !vif_lower_up(vif) || (oif != 0 && vif->index != oif))
            continue;
        for (int i = 0; i < vif->n_addrs; i++) {
            const struct net_vif_addr *a = &vif->addrs[i];
            if (a->v6 == v6 && addr_has_route(a) && a->prefix > best_prefix && addr_in(v6, dst, a->dst, a->prefix)) {
                best = vif;
                best_prefix = a->prefix;
                uint8_t all[4];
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
        if (entry->ns != ns || route->v6 != v6 || (oif != 0 && route->oif != oif) || route->prefix < best_prefix ||
                (route->prefix == best_prefix && route->metric >= way->metric) || !addr_in(v6, dst, route->dst, route->prefix))
            continue;
        struct net_vif *through = route->oif != 0 ? vif_find_locked(ns, route->oif, NULL) : NULL;
        if (route->type != NET_VIF_RTN_UNICAST || (through != NULL && vif_lower_up(through))) {
            best = through;
            best_prefix = route->prefix;
            best_route = route;
            way->broadcast = false;
            way->metric = route->metric;
            way->protocol = route->protocol;
        }
    }
    if (best_route != NULL && best_route->type != NET_VIF_RTN_UNICAST)
        return best_route->type == NET_VIF_RTN_BLACKHOLE ? _EINVAL :
            best_route->type == NET_VIF_RTN_PROHIBIT ? _EACCES : _EHOSTUNREACH;
    if (best == NULL) {
        // A socket kept to one link sends out of it whatever the routes say.
        if (oif == 0 || (best = vif_find_locked(ns, oif, NULL)) == NULL || !vif_lower_up(best))
            return _ENETUNREACH;
    }
    way->oif = best->index;
    if (best_route != NULL && best_route->has_gateway) {
        way->has_gateway = true;
        memcpy(way->gateway, best_route->gateway, 16);
    }
    if (best_route != NULL && best_route->has_src) {
        way->has_src = true;
        memcpy(way->src, best_route->src, 16);
    } else {
        way->has_src = vif_source(best, v6, way->has_gateway ? way->gateway : dst, way->src);
    }
    *out = best;
    return 0;
}

int net_vif_way(struct net_namespace *ns, bool v6, const uint8_t *dst, int oif, struct net_vif_way *way) {
    if (!net_vif_any())
        return _ENETUNREACH;
    struct net_vif *vif;
    lock(&vif_lock, 0);
    int err = vif_way_locked(ns, v6, dst, oif, way, &vif);
    unlock(&vif_lock);
    return err;
}

int net_vif_resolve(struct net_namespace *ns, bool v6, const uint8_t *dst,
        struct net_namespace **to, uint8_t *src, int *oif) {
    *oif = 0;
    if (!net_vif_any())
        return _ENETUNREACH;
    struct net_vif_way way;
    struct net_vif *out;
    lock(&vif_lock, 0);
    int err = vif_way_locked(ns, v6, dst, 0, &way, &out);
    if (err == 0) {
        struct net_vif *peer = out != NULL ? out->peer : NULL;
        if (out == NULL)
            *to = ns;
        else if (peer != NULL && peer->up && way.has_src && vif_local_locked(peer->ns, v6, dst))
            *to = peer->ns;
        else if (out->tun != NULL && way.has_src)
            *to = NULL, *oif = out->index;
        else
            err = _EHOSTUNREACH;
        memcpy(src, way.src, 16);
    }
    unlock(&vif_lock);
    return err;
}
