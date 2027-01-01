#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/calls.h"
#include "kernel/net_ns.h"
#include "kernel/sysctl.h"
#include "kernel/task.h"
#include "fs/net_fwd.h"
#include "fs/net_nf.h"
#include "fs/net_route.h"
#include "fs/net_vif.h"
#include "fs/sock/net_emul_far.h"

// ---- The way a connection goes: see fs/net_fwd.h -----------------------------
//
// Locks: walk_lock is held for reading all along a way, for the namespaces on it to
// stay. It is taken with fs/net_stack.c's held, and the locks of the links and of the
// rules are taken with it held.

static wrlock_t walk_lock;

__attribute__((constructor)) static void walk_lock_make(void) {
    wrlock_init(&walk_lock);
}

void net_fwd_namespace_gone(void) {
    write_lock(&walk_lock);
    write_unlock(&walk_lock);
}

// ---- datagrams that belong together
//
// The rules are asked about the first, and those that go the same way after it, or come
// back, are let by: with a policy of `drop`, a name server's answer comes in because it
// was asked for. A row is of the pairs of ends that have the same sum, either way round.
// When rules change, those that go the first one's way are asked about once more.

#define SAID_ROWS 1024
#define SAID_WAYS 4
#define SAID_S 120

struct said {
    uint64_t space;     // whose: a namespace, or a socket on the host
    bool v6;
    uint8_t src[16], dst[16];
    uint16_t sport, dport;
    uint32_t rules;
    time_t at;          // 0: nothing
};
static struct said (*said_rows)[SAID_WAYS];
static lock_t said_lock = LOCK_INITIALIZER;
static _Atomic uint32_t rules_serial;

static uint64_t space_of(const struct net_namespace *ns) {
    return ns != NULL ? ns->inode : 1;
}

static uint64_t space_of_socket(uint32_t hears) {
    return 1ull << 63 | hears;
}

static time_t said_now(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec + 1;
}

static uint32_t end_sum(const uint8_t *addr, uint16_t port) {
    uint32_t words[4], sum = port;
    memcpy(words, addr, 16);
    for (int i = 0; i < 4; i++)
        sum = (sum ^ words[i]) * 0x9e3779b1u;
    return sum ^ sum >> 15;
}

// The one that this belongs to; *back: against its way.
static struct said *said_find_locked(uint64_t space, const struct net_stack_ends *ends, bool *back) {
    const uint32_t sum = end_sum(ends->src, ends->sport) + end_sum(ends->dst, ends->dport) + (uint32_t) space;
    struct said *row = said_rows[sum % SAID_ROWS], *oldest = row;
    const time_t now = said_now();
    for (int i = 0; i < SAID_WAYS; i++) {
        struct said *said = &row[i];
        if (said->at < oldest->at)
            oldest = said;
        if (said->at == 0 || now - said->at > SAID_S || said->space != space || said->v6 != ends->v6)
            continue;
        *back = false;
        if (said->sport == ends->sport && said->dport == ends->dport && memcmp(said->src, ends->src, 16) == 0 && memcmp(said->dst, ends->dst, 16) == 0)
            return said;
        *back = true;
        if (said->sport == ends->dport && said->dport == ends->sport && memcmp(said->src, ends->dst, 16) == 0 && memcmp(said->dst, ends->src, 16) == 0)
            return said;
    }
    *back = false;
    oldest->at = 0;
    return oldest;
}

static bool said_known(uint64_t space, const struct net_stack_ends *ends) {
    bool back, known = false;
    lock(&said_lock, 0);
    if (said_rows != NULL) {
        struct said *said = said_find_locked(space, ends, &back);
        known = said->at != 0 && (back || said->rules == atomic_load(&rules_serial));
        if (known)
            said->at = said_now();
    }
    unlock(&said_lock);
    return known;
}

static void said_note(uint64_t space, const struct net_stack_ends *ends) {
    bool back;
    lock(&said_lock, 0);
    if (said_rows == NULL)
        said_rows = calloc(SAID_ROWS, sizeof(*said_rows));
    if (said_rows != NULL) {
        struct said *said = said_find_locked(space, ends, &back);
        if (said->at == 0 || !back) {
            *said = (struct said) {.space = space, .v6 = ends->v6, .sport = ends->sport, .dport = ends->dport, .rules = atomic_load(&rules_serial)};
            memcpy(said->src, ends->src, 16);
            memcpy(said->dst, ends->dst, 16);
        }
        said->at = said_now();
    }
    unlock(&said_lock);
}

void net_fwd_said(uint32_t hears, bool v6, const uint8_t *to, uint16_t port) {
    struct net_stack_ends ends = {.v6 = v6, .dport = port};
    memcpy(ends.dst, to, 16);
    said_note(space_of_socket(hears), &ends);
}

void net_fwd_changed(struct net_namespace *ns) {
    atomic_fetch_add(&rules_serial, 1);
    if (ns == NULL)
        net_stack_publish_rules();
}

#define STEPS_MAX 16
#define LO_INDEX 1

static bool addr_none(const uint8_t *addr) {
    static const uint8_t none[16];
    return memcmp(addr, none, 16) == 0;
}

static bool addr_loopback(bool v6, const uint8_t *addr) {
    static const uint8_t lo[16] = {[15] = 1};
    return v6 ? memcmp(addr, lo, 16) == 0 : addr[0] == 127;
}

static void loopback(bool v6, uint8_t out[16]) {
    memset(out, 0, 16);
    if (v6)
        out[15] = 1;
    else
        out[0] = 127, out[3] = 1;
}

static uint8_t addr_type(struct net_namespace *ns, bool v6, const uint8_t *addr) {
    struct host_reach reach;
    if (addr_loopback(v6, addr) || net_vif_local(ns, v6, addr) || (ns == NULL && host_reaches(v6, addr, &reach) && reach.own))
        return NET_NF_ADDR_LOCAL;
    if (v6 ? addr[0] == 0xff : addr[0] >= 224 && addr[0] < 240)
        return NET_NF_ADDR_MULTICAST;
    if (!v6 && memcmp(addr, "\xff\xff\xff\xff", 4) == 0)
        return NET_NF_ADDR_BROADCAST;
    return NET_NF_ADDR_UNICAST;
}

struct walk {
    struct net_namespace *ns;
    struct net_nf_flow flow;
    const struct net_fwd_who *who;
    struct net_vif_hop hop;
    int in;
    char in_name[NET_VIF_NAME_MAX];
    // Where it has been, and whether it was let by there for what went before it.
    struct net_namespace *been[STEPS_MAX + 2];
    int n_been;
    bool known;
};

// The next step from where it is, by its destination as that is now.
static int route(struct walk *walk, bool first) {
    const struct net_nf_flow *flow = &walk->flow;
    if (addr_loopback(flow->v6, flow->dst)) {
        if (walk->ns != NULL && !atomic_load(&walk->ns->lo_up))
            return _ENETUNREACH;
        memset(&walk->hop, 0, sizeof(walk->hop));
        walk->hop.kind = NET_VIF_HOP_HERE;
        walk->hop.has_src = true;
        loopback(flow->v6, walk->hop.src);
        return 0;
    }
    const struct net_vif_ask ask = {
        .oif = first ? walk->who->oif : 0, .mark = flow->mark, .uid = flow->uid,
        .src = first && !addr_none(flow->src) ? flow->src : NULL,
    };
    const int err = net_vif_hop(walk->ns, flow->v6, flow->dst, &ask, &walk->hop);
    struct host_reach reach;
    if (err == 0 && !walk->hop.has_src && walk->hop.kind == NET_VIF_HOP_HOST && host_reaches(flow->v6, flow->dst, &reach)) {
        walk->hop.has_src = true;
        memcpy(walk->hop.src, reach.src, 16);
        char name[IF_NAMESIZE];
        walk->hop.out = (int) reach.ifindex;
        if (host_ifname_by_index(reach.ifindex, name) != NULL)
            snprintf(walk->hop.out_name, sizeof(walk->hop.out_name), "%s", name);
    }
    return err;
}

static int asked(struct walk *walk, enum net_nf_hook hook) {
    if (walk->known || !net_nf_any(walk->ns, hook))
        return 0;
    struct net_nf_flow *flow = &walk->flow;
    const bool here = walk->hop.kind == NET_VIF_HOP_HERE;
    const bool goes = hook == NET_NF_OUTPUT || hook == NET_NF_POSTROUTING || hook == NET_NF_FORWARD;
    const bool came = hook == NET_NF_PREROUTING || hook == NET_NF_INPUT || hook == NET_NF_FORWARD;
    flow->in_name = came ? walk->in_name : NULL;
    flow->in = came ? walk->in : 0;
    flow->out_name = !goes ? NULL : here ? "lo" : walk->hop.out_name;
    flow->out = !goes ? 0 : here ? LO_INDEX : walk->hop.out;
    flow->src_type = addr_type(walk->ns, flow->v6, flow->src);
    flow->dst_type = addr_type(walk->ns, flow->v6, flow->dst);
    memset(flow->masquerade, 0, 16);
    if (hook == NET_NF_POSTROUTING) {
        memcpy(flow->masquerade, walk->hop.has_src ? walk->hop.src : flow->src, 16);
    } else if (hook == NET_NF_PREROUTING) {
        // (`redirect`: to the first address of the link it came in by.)
        struct net_vif_info info;
        struct host_reach reach;
        if (net_vif_get(walk->ns, walk->in, NULL, &info) == 0) {
            for (int i = info.n_addrs - 1; i >= 0; i--)
                if (info.addrs[i].v6 == flow->v6)
                    memcpy(flow->masquerade, info.addrs[i].addr, 16);
        } else if (walk->ns == NULL && host_reaches(flow->v6, flow->src, &reach)) {
            memcpy(flow->masquerade, reach.src, 16);
        }
    }
    switch (net_nf_ask(walk->ns, hook, flow)) {
        case NET_NF_ACCEPT: return 0;
        case NET_NF_REJECT: return _ECONNREFUSED;
        default: return hook == NET_NF_OUTPUT ? _EPERM : _ETIMEDOUT;
    }
}

// It is in another namespace now, which has seen nothing of it.
static struct net_stack_ends ends_now(const struct net_nf_flow *flow) {
    struct net_stack_ends ends = {.v6 = flow->v6, .sport = flow->sport, .dport = flow->dport};
    memcpy(ends.src, flow->src, 16);
    memcpy(ends.dst, flow->dst, 16);
    return ends;
}

static void enter(struct walk *walk, struct net_namespace *ns) {
    struct net_nf_flow *flow = &walk->flow;
    walk->ns = ns;
    walk->known = false;
    if (flow->proto == IPPROTO_UDP && net_nf_any(ns, NET_NF_HOOKS)) {
        const struct net_stack_ends ends = ends_now(flow);
        walk->known = said_known(space_of(ns), &ends);
        if (walk->n_been < STEPS_MAX + 2)
            walk->been[walk->n_been++] = ns;
    }
    flow->mark = flow->ct_mark = 0;
    flow->has_owner = flow->dnat = flow->snat = false;
    memcpy(flow->first_src, flow->src, 16);
    memcpy(flow->first_dst, flow->dst, 16);
    flow->first_sport = flow->sport;
    flow->first_dport = flow->dport;
}

struct net_fwd_who net_fwd_own(uint32_t mark, int oif) {
    struct net_fwd_who who = {.mark = mark, .oif = oif, .has_owner = current != NULL};
    if (current != NULL) {
        who.uid = current->euid;
        who.gid = current->egid;
    }
    return who;
}

// Is it still what it was sent as?
static bool same_as(const struct net_nf_flow *flow, const struct net_stack_ends *from) {
    return flow->sport == from->sport && flow->dport == from->dport && memcmp(flow->src, from->src, 16) == 0 &&
        (memcmp(flow->dst, from->dst, 16) == 0 || addr_none(from->dst));
}

int net_fwd_many(struct net_fwd_path *path, const struct net_fwd_who *who) {
    struct net_vif_info link;
    if (who->oif == 0 || !net_emul_for_many(path->from.ns, path->from.v6, path->from.dst))
        return 0;
    if ((path->from.ns == NULL || who->oif != NET_NS_LO_INDEX) &&
            (net_vif_get(path->from.ns, who->oif, NULL, &link) < 0 || link.kind == NET_VIF_TUN || link.kind == NET_VIF_TAP))
        return 0;
    if (net_fwd_walk(path, IPPROTO_UDP, who) == _EPERM)
        return _EPERM;
    path->kind = NET_FWD_MANY;
    path->translated = false;
    path->ends = path->from;
    path->ends.oif = who->oif;
    path->stays = path->no_loop = false;
    return 1;
}

int net_fwd_arrives(const struct net_stack_ends *came, uint8_t protocol, uint32_t hears) {
    if (!net_nf_any(came->ns, NET_NF_PREROUTING) && !net_nf_any(came->ns, NET_NF_INPUT))
        return 0;
    // What a socket on the host hears of is told by the far end alone.
    struct net_stack_ends ends = *came;
    if (hears != 0)
        memset(ends.dst, 0, 16), ends.dport = 0;
    const uint64_t space = hears != 0 ? space_of_socket(hears) : space_of(came->ns);
    if (protocol == IPPROTO_UDP && said_known(space, &ends))
        return 0;
    struct walk walk = {.ns = came->ns, .in = came->oif, .hop = {.kind = NET_VIF_HOP_HERE}};
    struct net_nf_flow *flow = &walk.flow;
    flow->v6 = came->v6;
    flow->proto = protocol;
    flow->icmp_type = came->v6 ? 128 : 8;
    flow->sport = came->sport;
    flow->dport = came->dport;
    memcpy(flow->src, came->src, 16);
    memcpy(flow->dst, came->dst, 16);
    memcpy(flow->first_src, came->src, 16);
    memcpy(flow->first_dst, came->dst, 16);
    flow->first_sport = came->sport;
    flow->first_dport = came->dport;
    struct net_vif_info info;
    char name[IF_NAMESIZE];
    if (came->oif == LO_INDEX)
        strcpy(walk.in_name, "lo");
    else if (net_vif_get(came->ns, came->oif, NULL, &info) == 0)
        snprintf(walk.in_name, sizeof(walk.in_name), "%s", info.name);
    else if (came->ns == NULL && host_ifname_by_index((unsigned) came->oif, name) != NULL)
        snprintf(walk.in_name, sizeof(walk.in_name), "%s", name);
    read_lock(&walk_lock);
    int err = asked(&walk, NET_NF_PREROUTING);
    if (err == 0) {
        // (It is here already: a rule that sends it elsewhere has come too late, and what
        // the others say is said of what it was.)
        memcpy(flow->dst, came->dst, 16);
        flow->dport = came->dport;
        flow->dnat = false;
        err = asked(&walk, NET_NF_INPUT);
    }
    read_unlock(&walk_lock);
    if (err == 0 && protocol == IPPROTO_UDP)
        said_note(space, &ends);
    return err;
}

// Who tells the sender that it got no further than here.
static void tells(const struct walk *walk, struct net_fwd_path *path) {
    path->told = true;
    memcpy(path->teller, path->from.dst, 16);
    if (walk->hop.kind == NET_VIF_HOP_HERE)
        return;
    // (A router by its address on the way back.)
    const struct net_vif_ask ask = {0};
    struct net_vif_way way;
    if (net_vif_way(walk->ns, walk->flow.v6, walk->flow.src, &ask, &way) == 0 && way.has_src)
        memcpy(path->teller, way.src, 16);
}

static int walk_way(struct net_fwd_path *path, uint8_t protocol, const struct net_fwd_who *who) {
    struct net_stack_ends *from = &path->from;
    struct walk walk = {.ns = from->ns, .who = who, .in = who->arrives ? who->oif : 0};
    struct net_nf_flow *flow = &walk.flow;
    flow->v6 = from->v6;
    flow->proto = protocol;
    flow->icmp_type = from->v6 ? 128 : 8;
    memcpy(flow->src, from->src, 16);
    memcpy(flow->dst, from->dst, 16);
    flow->sport = from->sport;
    flow->dport = from->dport;
    // (To no address is to oneself.)
    if (addr_none(flow->dst))
        loopback(flow->v6, flow->dst);

    int err;
    if (who->arrives) {
        char name[IF_NAMESIZE];
        if (host_ifname_by_index((unsigned) who->oif, name) != NULL)
            snprintf(walk.in_name, sizeof(walk.in_name), "%s", name);
        enter(&walk, walk.ns);
        err = asked(&walk, NET_NF_PREROUTING);
        if (err == 0)
            err = route(&walk, false);
    } else {
        err = route(&walk, true);
        if (err < 0)
            return err;
        if (addr_none(flow->src)) {
            if (!walk.hop.has_src)
                return _EHOSTUNREACH;
            memcpy(flow->src, walk.hop.src, 16);
            memcpy(from->src, walk.hop.src, 16);
        }
        enter(&walk, walk.ns);
        flow->mark = who->mark;
        flow->uid = who->uid;
        flow->gid = who->gid;
        flow->has_owner = who->has_owner;
        uint8_t dst[16];
        const uint32_t mark = flow->mark;
        memcpy(dst, flow->dst, 16);
        err = asked(&walk, NET_NF_OUTPUT);
        if (err == 0 && (memcmp(dst, flow->dst, 16) != 0 || mark != flow->mark))
            err = route(&walk, false);
    }

    path->told = path->expired = false;
    path->ends.ttl = from->ttl;
    bool forwards = who->arrives && sysctl_main_forwards(flow->v6);
    for (int step = 0; err == 0; step++) {
        const bool came = step > 0 || who->arrives;
        const struct net_vif_hop *hop = &walk.hop;
        if (hop->kind == NET_VIF_HOP_HERE) {
            if (!came)
                walk.in = LO_INDEX, strcpy(walk.in_name, "lo");
            if (!came && (err = asked(&walk, NET_NF_POSTROUTING)) < 0)
                break;
            // (The host brings it there, and is not asked to let it by twice.)
            flow->look = who->by_host && walk.ns == NULL;
            if (!flow->look || protocol != IPPROTO_UDP || !same_as(flow, from))
                err = asked(&walk, NET_NF_INPUT);
            path->kind = walk.ns != NULL ? NET_FWD_NS : NET_FWD_MAIN;
            break;
        }
        // (One that does not forward says nothing about it.)
        if (step == STEPS_MAX || (came && !forwards)) {
            err = step == STEPS_MAX ? _EHOSTUNREACH : _ETIMEDOUT;
            break;
        }
        if (came && from->ttl != 0 && path->ends.ttl-- <= 1) {
            path->ends.ttl = 1;
            path->expired = true;
            tells(&walk, path);
            return _ETIMEDOUT;
        }
        if ((came && (err = asked(&walk, NET_NF_FORWARD)) < 0) || (err = asked(&walk, NET_NF_POSTROUTING)) < 0)
            break;
        if (hop->kind == NET_VIF_HOP_HOST) {
            // From an address nobody out there has, and so with no way back.
            if (came && !flow->snat && !who->arrives && addr_type(NULL, flow->v6, flow->src) != NET_NF_ADDR_LOCAL)
                err = _EHOSTUNREACH;
            path->kind = NET_FWD_OUTSIDE;
            break;
        }
        if (hop->kind == NET_VIF_HOP_TUN) {
            path->kind = NET_FWD_TUN;
            walk.in = hop->out;
            break;
        }
        if (hop->kind != NET_VIF_HOP_NEXT) {
            err = _EHOSTUNREACH;
            break;
        }
        forwards = hop->to_forwards;
        walk.in = hop->in;
        memcpy(walk.in_name, hop->in_name, sizeof(walk.in_name));
        if (hop->to != walk.ns)
            enter(&walk, hop->to);
        if ((err = asked(&walk, NET_NF_PREROUTING)) == 0)
            err = route(&walk, false);
        // (A router with no route for it says so, and the one that sent it is told.)
        if (err == _ENETUNREACH)
            err = _EHOSTUNREACH;
    }
    if (err == _ECONNREFUSED)
        tells(&walk, path);
    if (err < 0)
        return err;
    path->ends = (struct net_stack_ends) {
        .ns = walk.ns, .oif = walk.in, .v6 = flow->v6, .sport = flow->sport, .dport = flow->dport, .ttl = path->ends.ttl,
    };
    memcpy(path->ends.src, flow->src, 16);
    memcpy(path->ends.dst, flow->dst, 16);
    if (protocol == IPPROTO_UDP && same_as(flow, from)) {
        const struct net_stack_ends ends = ends_now(flow);
        for (int i = 0; i < walk.n_been; i++)
            said_note(space_of(walk.been[i]), &ends);
    }
    path->translated = memcmp(from->src, flow->src, 16) != 0 || (memcmp(from->dst, flow->dst, 16) != 0 && !addr_none(from->dst)) ||
        from->sport != flow->sport || from->dport != flow->dport;
    return 0;
}

int net_fwd_walk(struct net_fwd_path *path, uint8_t protocol, const struct net_fwd_who *who) {
    read_lock(&walk_lock);
    const int err = walk_way(path, protocol, who);
    read_unlock(&walk_lock);
    return err;
}
