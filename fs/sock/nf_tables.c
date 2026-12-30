#include "fs/sock/sock_internal.h"
#include "fs/sock/nf_tables.h"
#include "fs/net_fwd.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/ns_ckpt.h"

// ---- NETLINK_NETFILTER: nf_tables' rules, kept and told ----------------------
//
// nft, iptables-nft and netavark send their changes as a batch, which is made as
// a whole or not at all: it is made to a copy of the rules, and the copy takes
// their place at the end. The parts of a rule are told again as the bytes they
// were sent as. What they mean is nf_rules.c's.

#define NFNL_SUBSYS_CTNETLINK_ 1
#define NFNL_SUBSYS_CTNETLINK_EXP_ 2
#define NFNL_SUBSYS_NFTABLES_ 10
#define NFNL_SUBSYS_NFT_COMPAT_ 11
#define NFNL_MSG_BATCH_BEGIN_ 0x10
#define NFNL_MSG_BATCH_END_ 0x11

#define NLM_F_ECHO_ 0x8
#define NLM_F_REPLACE_NF_ 0x100
#define NLM_F_NONREC_NF_ 0x100
#define NLM_F_EXCL_NF_ 0x200
#define NLM_F_CREATE_NF_ 0x400
#define NLM_F_APPEND_NF_ 0x800
#define NLA_F_NESTED_NF_ 0x8000

enum {
    MSG_NEWTABLE, MSG_GETTABLE, MSG_DELTABLE, MSG_NEWCHAIN, MSG_GETCHAIN, MSG_DELCHAIN, MSG_NEWRULE, MSG_GETRULE,
    MSG_DELRULE, MSG_NEWSET, MSG_GETSET, MSG_DELSET, MSG_NEWSETELEM, MSG_GETSETELEM, MSG_DELSETELEM, MSG_NEWGEN,
    MSG_GETGEN, MSG_TRACE, MSG_NEWOBJ, MSG_GETOBJ, MSG_DELOBJ, MSG_GETOBJ_RESET, MSG_NEWFLOWTABLE, MSG_GETFLOWTABLE,
    MSG_DELFLOWTABLE, MSG_GETRULE_RESET, MSG_DESTROYTABLE, MSG_DESTROYCHAIN, MSG_DESTROYRULE, MSG_DESTROYSET,
    MSG_DESTROYSETELEM, MSG_DESTROYOBJ, MSG_DESTROYFLOWTABLE, MSG_GETSETELEM_RESET,
};

struct nfgenmsg_ {
    uint8_t family, version;
    uint16_t res_id;
};

struct net_nf {
    struct nf_ruleset *rules;       // or NULL
    uint32_t generation;
    _Atomic unsigned hooks;         // a bit for each that has a chain
    // Who changes the rules, or tells of them, has this for as long as it takes, and
    // takes nf_lock, after it, to put others in their place. So a batch, however long,
    // is waited for only by who does the same in this namespace.
    lock_t changing;
};

// Held where connections are asked about.
static lock_t nf_lock = LOCK_INITIALIZER;
static struct net_nf main_nf = {.generation = 1, .changing = LOCK_INITIALIZER};

// With nf_lock held.
static struct net_nf *nf_of_locked(struct net_namespace *ns, bool make) {
    if (ns == NULL)
        return &main_nf;
    struct net_nf *nf = atomic_load(&ns->nf);
    if (nf == NULL && make && (nf = calloc(1, sizeof(*nf))) != NULL) {
        nf->generation = 1;
        lock_init(&nf->changing, "nf_changing\0");
        atomic_store(&ns->nf, nf);
    }
    return nf;
}

static struct net_nf *nf_to_change(struct net_namespace *ns) {
    lock(&nf_lock, 0);
    struct net_nf *nf = nf_of_locked(ns, true);
    unlock(&nf_lock);
    if (nf != NULL)
        lock(&nf->changing, 0);
    return nf;
}

// ---- lists

static bool room_for(void *list, int n, int *room) {
    if (n < *room)
        return true;
    void **at = list;
    const int more = *room != 0 ? *room * 2 : 4;
    void *bigger = realloc(*at, (size_t) more * sizeof(void *));
    if (bigger == NULL)
        return false;
    *at = bigger;
    *room = more;
    return true;
}

#define LIST_ADD(list, n, room, what) (room_for(&(list), (n), &(room)) ? ((list)[(n)++] = (what), true) : false)

static void list_cut(void *list, int *n, int at) {
    void **slots = list;
    memmove(slots + at, slots + at + 1, (size_t) (*n - at - 1) * sizeof(void *));
    (*n)--;
}

// ---- what is found by a hash

// Who sends the names and the keys may not know where they go.
static uint64_t seed;
static void seed_make(void) {
    arc4random_buf(&seed, sizeof(seed));
}

static uint32_t hash_bytes(const void *data, size_t len, uint32_t more) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, seed_make);
    const uint8_t *at = data;
    uint64_t hash = seed ^ more;
    for (; len != 0; at += len < 8 ? len : 8, len -= len < 8 ? len : 8) {
        uint64_t word = 0;
        memcpy(&word, at, len < 8 ? len : 8);
        const unsigned __int128 wide = (unsigned __int128) (hash ^ word) * (0x9e3779b97f4a7c15u ^ (seed << 1));
        hash = (uint64_t) wide ^ (uint64_t) (wide >> 64);
    }
    return (uint32_t) (hash ^ hash >> 32);
}

static char name_gone;      // a slot that had one

static uint32_t name_slot(const struct nf_names *names, const char *name) {
    uint32_t at = hash_bytes(name, strlen(name), 0) & (names->room - 1);
    while (names->slots[at] != NULL && (names->slots[at] == &name_gone || strcmp(names->slots[at], name) != 0))
        at = (at + 1) & (names->room - 1);
    return at;
}

static void *names_find(const struct nf_names *names, const char *name) {
    return names->room != 0 ? names->slots[name_slot(names, name)] : NULL;
}

static bool names_add(struct nf_names *names, void *thing) {
    if ((names->used + 1) * 4 > names->room * 3) {
        uint32_t there = 0;
        for (uint32_t i = 0; i < names->room; i++)
            there += names->slots[i] != NULL && names->slots[i] != &name_gone;
        struct nf_names more = {.room = 8, .used = there};
        while ((there + 1) * 2 > more.room)
            more.room *= 2;
        if ((more.slots = calloc(more.room, sizeof(*more.slots))) == NULL)
            return false;
        for (uint32_t i = 0; i < names->room; i++)
            if (names->slots[i] != NULL && names->slots[i] != &name_gone)
                more.slots[name_slot(&more, names->slots[i])] = names->slots[i];
        free(names->slots);
        *names = more;
    }
    names->slots[name_slot(names, thing)] = thing;
    names->used++;
    return true;
}

static void names_cut(struct nf_names *names, const char *name) {
    if (names->room != 0) {
        const uint32_t at = name_slot(names, name);
        if (names->slots[at] != NULL)
            names->slots[at] = &name_gone;
    }
}

static uint32_t elem_hash(const struct nf_set *set, const struct nf_elem *elem) {
    const uint32_t hash = hash_bytes(elem->key, set->key_len, elem->flags);
    return elem->has_end ? hash_bytes(elem->key_end, set->key_len, hash) : hash;
}

// The slot of the element that is this one but for its data, or of none.
static uint32_t elem_slot(const struct nf_set *set, const struct nf_elem *elem) {
    uint32_t at = elem_hash(set, elem) & (set->index_room - 1);
    for (; set->index[at] != 0; at = (at + 1) & (set->index_room - 1)) {
        if (set->index[at] == UINT32_MAX)
            continue;
        const struct nf_elem *each = set->elems[set->index[at] - 1];
        if (each == elem || (each->flags == elem->flags && memcmp(each->key, elem->key, sizeof(elem->key)) == 0 &&
                each->has_end == elem->has_end && memcmp(each->key_end, elem->key_end, sizeof(elem->key_end)) == 0))
            break;
    }
    return at;
}

static int elem_at(const struct nf_set *set, const struct nf_elem *elem) {
    return set->index_room != 0 ? (int) set->index[elem_slot(set, elem)] - 1 : -1;
}

const struct nf_elem *nf_set_exact(const struct nf_set *set, const uint8_t *key) {
    if (set->index_room == 0)
        return NULL;
    uint32_t at = hash_bytes(key, set->key_len, 0) & (set->index_room - 1);
    for (; set->index[at] != 0; at = (at + 1) & (set->index_room - 1)) {
        const struct nf_elem *each = set->index[at] != UINT32_MAX ? set->elems[set->index[at] - 1] : NULL;
        if (each != NULL && each->flags == 0 && !each->has_end && memcmp(each->key, key, set->key_len) == 0)
            return each;
    }
    return NULL;
}

static void set_unsort(struct nf_set *set) {
    free(set->sorted);
    set->sorted = NULL;
    set->n_sorted = 0;
}

// One that is not there yet.
static bool set_add(struct nf_set *set, struct nf_elem *elem) {
    if ((set->index_used + 1) * 4 > set->index_room * 3) {
        uint32_t room = 8;
        while (((uint32_t) set->n_elems + 1) * 2 > room)
            room *= 2;
        uint32_t *index = calloc(room, sizeof(*index));
        if (index == NULL)
            return false;
        free(set->index);
        set->index = index;
        set->index_room = room;
        set->index_used = (uint32_t) set->n_elems;
        for (int e = 0; e < set->n_elems; e++) {
            uint32_t at = elem_hash(set, set->elems[e]) & (room - 1);
            while (index[at] != 0)
                at = (at + 1) & (room - 1);
            index[at] = (uint32_t) e + 1;
        }
    }
    if (!LIST_ADD(set->elems, set->n_elems, set->room, elem))
        return false;
    uint32_t at = elem_hash(set, elem) & (set->index_room - 1);
    while (set->index[at] != 0)
        at = (at + 1) & (set->index_room - 1);
    set->index[at] = (uint32_t) set->n_elems;
    set->index_used++;
    set->n_ranges += elem->has_end;
    if (elem->flags & NFT_SET_ELEM_CATCHALL_)
        set->rest = elem;
    set_unsort(set);
    return true;
}

// Takes one out, whose reference is the caller's then. The last one takes its place.
static struct nf_elem *set_cut(struct nf_set *set, int which) {
    struct nf_elem *elem = set->elems[which], *last = set->elems[set->n_elems - 1];
    const uint32_t was = elem_slot(set, elem), moved = elem_slot(set, last);
    set->index[moved] = (uint32_t) which + 1;
    set->index[was] = UINT32_MAX;
    set->elems[which] = last;
    set->n_elems--;
    set->n_ranges -= elem->has_end;
    if (set->rest == elem)
        set->rest = NULL;
    set_unsort(set);
    return elem;
}

static int by_key(const void *a, const void *b) {
    const struct nf_elem *one = *(struct nf_elem *const *) a, *other = *(struct nf_elem *const *) b;
    const int order = memcmp(one->key, other->key, sizeof(one->key));
    // (One may end where the next one starts.)
    return order != 0 ? order : (int) (other->flags & NFT_SET_ELEM_INTERVAL_END_) - (int) (one->flags & NFT_SET_ELEM_INTERVAL_END_);
}

// (Without the memory for it they are gone through one by one.)
static void set_sort(struct nf_set *set) {
    if (!(set->flags & NFT_SET_INTERVAL_) || set->sorted != NULL || set->n_ranges != 0 ||
            (set->sorted = malloc(((size_t) set->n_elems + 1) * sizeof(*set->sorted))) == NULL)
        return;
    for (int e = 0; e < set->n_elems; e++)
        if (!(set->elems[e]->flags & NFT_SET_ELEM_CATCHALL_))
            set->sorted[set->n_sorted++] = set->elems[e];
    qsort(set->sorted, (size_t) set->n_sorted, sizeof(*set->sorted), by_key);
}

// ---- what is kept, copied and freed

static struct nf_blob *blob_new(const void *data, size_t len) {
    struct nf_blob *blob = malloc(sizeof(*blob) + len);
    if (blob != NULL) {
        blob->len = len;
        memcpy(blob->data, data, len);
    }
    return blob;
}

struct nf_blob *nf_blob_of(const struct nlattr_ *attr) {
    return blob_new(attr + 1, attr->nla_len - sizeof(*attr));
}

static struct nf_blob *blob_copy(const struct nf_blob *blob) {
    return blob != NULL ? blob_new(blob->data, blob->len) : NULL;
}

static void rule_release(struct nf_rule *rule) {
    if (rule == NULL || atomic_fetch_sub(&rule->refs, 1) != 1)
        return;
    for (int i = 0; i < rule->n_exprs; i++)
        nf_expr_free(&rule->exprs[i]);
    free(rule->userdata);
    free(rule);
}

static void chain_free(struct nf_chain *chain) {
    for (int i = 0; i < chain->n_rules; i++)
        rule_release(chain->rules[i]);
    if (chain->rules != NULL)
        free(chain->rules - chain->front);
    free(chain->hook_raw);
    free(chain->userdata);
    free(chain);
}

static void elem_release(struct nf_elem *elem) {
    if (elem == NULL || atomic_fetch_sub(&elem->refs, 1) != 1)
        return;
    free(elem->verdict);
    free(elem->raw);
    free(elem);
}

static void set_free(struct nf_set *set) {
    for (int i = 0; i < set->n_elems; i++)
        elem_release(set->elems[i]);
    free(set->elems);
    free(set->index);
    free(set->sorted);
    free(set->userdata);
    free(set->desc);
    free(set);
}

static void object_release(struct nf_object *object) {
    if (atomic_fetch_sub(&object->refs, 1) != 1)
        return;
    free(object->data);
    free(object->userdata);
    free(object);
}

static void table_free(struct nf_table *table) {
    for (int i = 0; i < table->n_chains; i++)
        chain_free(table->chains[i]);
    for (int i = 0; i < table->n_sets; i++)
        set_free(table->sets[i]);
    for (int i = 0; i < table->n_objects; i++)
        object_release(table->objects[i]);
    free(table->chains);
    free(table->sets);
    free(table->objects);
    free(table->chain_names.slots);
    free(table->set_names.slots);
    free(table->userdata);
    free(table);
}

// (Freed if there is no room for it.)
static bool table_add_chain(struct nf_table *table, struct nf_chain *chain) {
    if (room_for(&table->chains, table->n_chains, &table->room_chains) && names_add(&table->chain_names, chain)) {
        table->chains[table->n_chains++] = chain;
        return true;
    }
    chain_free(chain);
    return false;
}

static bool table_add_set(struct nf_table *table, struct nf_set *set) {
    if (room_for(&table->sets, table->n_sets, &table->room_sets) && names_add(&table->set_names, set)) {
        table->sets[table->n_sets++] = set;
        return true;
    }
    set_free(set);
    return false;
}

static void ruleset_free(struct nf_ruleset *set) {
    if (set == NULL)
        return;
    for (int i = 0; i < set->n_tables; i++)
        table_free(set->tables[i]);
    for (int h = 0; h < NET_NF_HOOKS; h++)
        free(set->hooks[h].list);
    free(set->tables);
    free(set);
}

static void *copied(const void *from, size_t size, bool *ok) {
    if (size == 0 || from == NULL)
        return NULL;
    void *to = malloc(size);
    if (to != NULL)
        memcpy(to, from, size);
    else
        *ok = false;
    return to;
}

// A copy, whose rules, elements and objects are the same ones. What it could not
// be given makes it none.
static struct nf_ruleset *ruleset_copy(const struct nf_ruleset *from) {
    struct nf_ruleset *to = calloc(1, sizeof(*to));
    if (to == NULL || from == NULL)
        return to;
    to->last_handle = from->last_handle;
    bool ok = true;
    for (int t = 0; ok && t < from->n_tables; t++) {
        const struct nf_table *old = from->tables[t];
        struct nf_table *table = malloc(sizeof(*table));
        if (table == NULL)
            break;
        *table = *old;
        table->chains = NULL, table->sets = NULL, table->objects = NULL;
        table->n_chains = table->room_chains = table->n_sets = table->room_sets = table->n_objects = table->room_objects = 0;
        memset(&table->chain_names, 0, sizeof(table->chain_names));
        memset(&table->set_names, 0, sizeof(table->set_names));
        table->idle_chains = NULL, table->idle_sets = NULL;
        table->userdata = blob_copy(old->userdata);
        if (!LIST_ADD(to->tables, to->n_tables, to->room, table)) {
            table_free(table);
            break;
        }
        for (int c = 0; ok && c < old->n_chains; c++) {
            const struct nf_chain *was = old->chains[c];
            struct nf_chain *chain = calloc(1, sizeof(*chain));
            if (chain != NULL)
                memcpy(chain->name, was->name, sizeof(chain->name));
            if (chain == NULL || !table_add_chain(table, chain)) {
                ok = false;
                break;
            }
            memcpy(chain->type, was->type, sizeof(chain->type));
            chain->handle = was->handle, chain->flags = was->flags, chain->base = was->base, chain->hook = was->hook;
            chain->priority = was->priority, chain->policy = was->policy, chain->counted = was->counted, chain->refs = was->refs;
            chain->was = was;
            chain->was_packets = atomic_load(&was->packets);
            chain->was_bytes = atomic_load(&was->bytes);
            atomic_store(&chain->packets, chain->was_packets);
            atomic_store(&chain->bytes, chain->was_bytes);
            chain->hook_raw = blob_copy(was->hook_raw);
            chain->userdata = blob_copy(was->userdata);
            for (int r = 0; ok && r < was->n_rules; r++) {
                ok = LIST_ADD(chain->rules, chain->n_rules, chain->room, was->rules[r]);
                if (ok)
                    atomic_fetch_add(&was->rules[r]->refs, 1);
            }
        }
        for (int s = 0; ok && s < old->n_sets; s++) {
            const struct nf_set *was = old->sets[s];
            struct nf_set *set = malloc(sizeof(*set));
            if (set == NULL) {
                ok = false;
                break;
            }
            *set = *was;
            set->id = 0;
            set->height = 0;
            set->idle_next = NULL, set->idle = set->dead = false;
            set->userdata = blob_copy(was->userdata);
            set->desc = blob_copy(was->desc);
            set->room = was->n_elems;
            set->elems = copied(was->elems, (size_t) was->n_elems * sizeof(*set->elems), &ok);
            set->index = copied(was->index, (size_t) was->index_room * sizeof(*set->index), &ok);
            set->sorted = copied(was->sorted, (size_t) was->n_sorted * sizeof(*set->sorted), &ok);
            if (set->elems == NULL)
                set->n_elems = 0;
            for (int e = 0; e < set->n_elems; e++)
                atomic_fetch_add(&set->elems[e]->refs, 1);
            ok &= table_add_set(table, set);
        }
        for (int o = 0; ok && o < old->n_objects; o++) {
            ok = LIST_ADD(table->objects, table->n_objects, table->room_objects, old->objects[o]);
            if (ok)
                atomic_fetch_add(&old->objects[o]->refs, 1);
        }
    }
    if (!ok || to->n_tables != from->n_tables) {
        ruleset_free(to);
        return NULL;
    }
    return to;
}

// ---- what is found

struct nf_chain *nf_chain_find(const struct nf_table *table, const char *name) {
    return names_find(&table->chain_names, name);
}

struct nf_set *nf_set_find(const struct nf_table *table, const char *name) {
    return names_find(&table->set_names, name);
}

// Some have no name but in a rule, and go with the last one that has them.
static bool chain_unnamed(const struct nf_chain *chain) {
    return (chain->flags & 4) != 0;
}

static bool set_unnamed(const struct nf_set *set) {
    return (set->flags & NFT_SET_ANONYMOUS_) != 0;
}

static void chain_idle(struct nf_table *table, struct nf_chain *chain) {
    if (chain->idle || chain->refs != 0)
        return;
    chain->idle = true;
    chain->idle_next = table->idle_chains;
    table->idle_chains = chain;
}

static void set_idle(struct nf_table *table, struct nf_set *set) {
    if (set->idle || set->refs != 0 || !set_unnamed(set))
        return;
    set->idle = true;
    set->idle_next = table->idle_sets;
    table->idle_sets = set;
}

// One more that goes to a chain, or looks up a set, or (`by` is -1) one less.
static void verdict_count(struct nf_table *table, const struct nf_verdict *verdict, int by) {
    struct nf_chain *to = verdict != NULL && verdict->chain[0] != '\0' ? nf_chain_find(table, verdict->chain) : NULL;
    if (to != NULL) {
        to->refs += (uint32_t) by;
        chain_idle(table, to);
    }
}

static void rule_count(struct nf_table *table, const struct nf_rule *rule, int by) {
    for (int e = 0; e < rule->n_exprs; e++) {
        const struct nf_expr *expr = &rule->exprs[e];
        verdict_count(table, expr->verdict, by);
        struct nf_set *set = nf_expr_is(expr, "lookup") ? nf_set_find(table, expr->name) : NULL;
        if (set != NULL) {
            set->refs += (uint32_t) by;
            set_idle(table, set);
        }
    }
}

// A rule of the table's goes, and an element.
static void rule_drop(struct nf_table *table, struct nf_rule *rule) {
    rule_count(table, rule, -1);
    rule_release(rule);
}

static void elem_drop(struct nf_table *table, struct nf_elem *elem) {
    verdict_count(table, elem->verdict, -1);
    elem_release(elem);
}

// What goes by itself, whoever may still mean to have it.
static void chain_drop(struct nf_table *table, struct nf_chain *chain) {
    names_cut(&table->chain_names, chain->name);
    for (int r = 0; r < chain->n_rules; r++)
        rule_drop(table, chain->rules[r]);
    chain->n_rules = 0;
}

static void set_drop(struct nf_table *table, struct nf_set *set) {
    names_cut(&table->set_names, set->name);
    for (int e = 0; e < set->n_elems; e++)
        elem_drop(table, set->elems[e]);
    set->n_elems = 0;
}

// Those that nobody has go, and what only they had after them: the ones without a
// name at the end of a batch, or (`all`) every chain. They are taken out of the lists
// at the end, at once.
static void table_sweep(struct nf_table *table, bool all) {
    bool any = false;
    while (table->idle_chains != NULL || (table->idle_sets != NULL && !all)) {
        struct nf_chain *chain = table->idle_chains;
        if (chain != NULL) {
            table->idle_chains = chain->idle_next;
            chain->idle = false;
            if (chain->refs != 0 || (!all && !chain_unnamed(chain)))
                continue;
            chain_drop(table, chain);
            chain->dead = any = true;
            continue;
        }
        struct nf_set *set = table->idle_sets;
        table->idle_sets = set->idle_next;
        set->idle = false;
        if (set->refs != 0)
            continue;
        set_drop(table, set);
        set->dead = any = true;
    }
    if (!any)
        return;
    int kept = 0;
    for (int c = 0; c < table->n_chains; c++) {
        if (table->chains[c]->dead)
            chain_free(table->chains[c]);
        else
            table->chains[kept++] = table->chains[c];
    }
    table->n_chains = kept;
    kept = 0;
    for (int i = 0; i < table->n_sets; i++) {
        if (table->sets[i]->dead)
            set_free(table->sets[i]);
        else
            table->sets[kept++] = table->sets[i];
    }
    table->n_sets = kept;
}

static struct nf_table *table_find(const struct nf_ruleset *set, uint8_t family, const char *name) {
    for (int i = 0; set != NULL && i < set->n_tables; i++)
        if (set->tables[i]->family == family && strcmp(set->tables[i]->name, name) == 0)
            return set->tables[i];
    return NULL;
}

// ---- attributes

bool nf_be32(const void *attrs, size_t len, uint16_t type, uint32_t *out) {
    const struct nlattr_ *attr = attrs != NULL ? netlink_attr_find(attrs, len, type) : NULL;
    if (attr == NULL || attr->nla_len < sizeof(*attr) + 4)
        return false;
    uint32_t value;
    memcpy(&value, attr + 1, 4);
    *out = ntohl(value);
    return true;
}

bool nf_be64(const void *attrs, size_t len, uint16_t type, uint64_t *out) {
    const struct nlattr_ *attr = attrs != NULL ? netlink_attr_find(attrs, len, type) : NULL;
    if (attr == NULL || attr->nla_len < sizeof(*attr) + 8)
        return false;
    uint32_t value[2];
    memcpy(value, attr + 1, 8);
    *out = (uint64_t) ntohl(value[0]) << 32 | ntohl(value[1]);
    return true;
}

int nf_string(const void *attrs, size_t len, uint16_t type, char *out, size_t size) {
    out[0] = '\0';
    const struct nlattr_ *attr = attrs != NULL ? netlink_attr_find(attrs, len, type) : NULL;
    if (attr == NULL)
        return _ENOENT;
    const size_t n = strnlen((const char *) (attr + 1), attr->nla_len - sizeof(*attr));
    if (n >= size)
        return _EINVAL;
    memcpy(out, attr + 1, n);
    out[n] = '\0';
    return 0;
}

static const void *inside(const struct nlattr_ *attr, size_t *len) {
    *len = attr->nla_len - sizeof(*attr);
    return attr + 1;
}

int nf_value(const void *attrs, size_t len, uint16_t type, uint8_t *out, uint32_t *value_len) {
    const struct nlattr_ *attr = attrs != NULL ? netlink_attr_find(attrs, len, type) : NULL;
    if (attr == NULL)
        return _EINVAL;
    size_t n;
    const void *in = inside(attr, &n);
    const struct nlattr_ *value = netlink_attr_find(in, n, 1);
    if (value == NULL)
        return _EINVAL;
    const size_t size = value->nla_len - sizeof(*value);
    if (size == 0 || size > NFT_DATA_MAX)
        return _EINVAL;
    memset(out, 0, NFT_DATA_MAX);
    memcpy(out, value + 1, size);
    *value_len = (uint32_t) size;
    return 0;
}

int nf_verdict_parse(const struct nlattr_ *attr, struct nf_verdict **out, uint32_t *chain_id) {
    size_t n;
    const void *in = inside(attr, &n);
    const struct nlattr_ *verdict = netlink_attr_find(in, n, 2);
    if (verdict == NULL)
        return _EINVAL;
    in = inside(verdict, &n);
    uint32_t code;
    if (!nf_be32(in, n, 1, &code))
        return _EINVAL;
    struct nf_verdict *made = calloc(1, sizeof(*made));
    if (made == NULL)
        return _ENOMEM;
    made->code = (int32_t) code;
    *chain_id = 0;
    int err = 0;
    if (made->code == NFT_JUMP_ || made->code == NFT_GOTO_) {
        err = nf_string(in, n, 2, made->chain, sizeof(made->chain));
        if (err == _ENOENT)
            err = nf_be32(in, n, 3, chain_id) ? 0 : _EINVAL;
    } else if (made->code != NFT_CONTINUE_ && made->code != NFT_BREAK_ && made->code != NFT_RETURN_ &&
            made->code != NF_ACCEPT_ && made->code != NF_DROP_ && (code & 0xff) != 3 /* NF_QUEUE */) {
        err = _EINVAL;
    }
    if (err < 0) {
        free(made);
        return err;
    }
    *out = made;
    return 0;
}

// ---- messages

struct out {
    uint8_t *data;
    size_t len, room;
    bool failed;
};

static void out_raw(struct out *out, const void *data, size_t len) {
    const size_t padded = NLA_ALIGN(len);
    if (out->failed)
        return;
    if (out->len + padded > out->room) {
        const size_t room = (out->len + padded) * 2;
        uint8_t *bigger = realloc(out->data, room);
        if (bigger == NULL) {
            out->failed = true;
            return;
        }
        out->data = bigger;
        out->room = room;
    }
    if (len != 0)
        memcpy(out->data + out->len, data, len);
    memset(out->data + out->len + len, 0, padded - len);
    out->len += padded;
}

static void put(struct out *out, uint16_t type, const void *data, size_t len) {
    const struct nlattr_ attr = {.nla_len = (uint16_t) (sizeof(attr) + len), .nla_type = type};
    out_raw(out, &attr, sizeof(attr));
    out_raw(out, data, len);
}

static void put_blob(struct out *out, uint16_t type, const struct nf_blob *blob) {
    if (blob != NULL)
        put(out, type, blob->data, blob->len);
}

static void put_text(struct out *out, uint16_t type, const char *text) {
    put(out, type, text, strlen(text) + 1);
}

static void put32(struct out *out, uint16_t type, uint32_t value) {
    value = htonl(value);
    put(out, type, &value, 4);
}

static void put64(struct out *out, uint16_t type, uint64_t value) {
    const uint32_t parts[2] = {htonl((uint32_t) (value >> 32)), htonl((uint32_t) value)};
    put(out, type, parts, 8);
}

static size_t nest(struct out *out, uint16_t type) {
    const size_t at = out->len;
    put(out, (uint16_t) (type | NLA_F_NESTED_NF_), NULL, 0);
    return at;
}

static void nest_end(struct out *out, size_t at) {
    if (!out->failed)
        ((struct nlattr_ *) (out->data + at))->nla_len = (uint16_t) (out->len - at);
}

// Whole messages, one after another, to be sent or kept.
static size_t message(struct out *out, uint16_t type, uint16_t flags, uint32_t seq, uint8_t family, uint32_t generation) {
    const size_t at = out->len;
    const struct nlmsghdr_ hdr = {.nlmsg_type = type, .nlmsg_flags = flags, .nlmsg_seq = seq};
    out_raw(out, &hdr, sizeof(hdr));
    const struct nfgenmsg_ gen = {.family = family, .res_id = htons((uint16_t) generation)};
    out_raw(out, &gen, sizeof(gen));
    return at;
}

static void message_end(struct out *out, size_t at) {
    if (!out->failed)
        ((struct nlmsghdr_ *) (out->data + at))->nlmsg_len = (uint32_t) (out->len - at);
}

// Sends them. A dump's go several to a datagram, but not more than a reader has
// room for (iptables' is 32 KB).
#define DATAGRAM_MAX 16384

static int out_send(struct fd *sock, struct out *out) {
    int err = out->failed ? _ENOMEM : 0;
    size_t in_one = 0;
    for (size_t at = 0; err >= 0 && at < out->len;) {
        const struct nlmsghdr_ *hdr = (const struct nlmsghdr_ *) (out->data + at);
        if ((hdr->nlmsg_flags & NLM_F_MULTI_) && in_one != 0 && in_one + hdr->nlmsg_len > DATAGRAM_MAX) {
            netlink_append_break(sock);
            in_one = 0;
        }
        in_one += hdr->nlmsg_len;
        err = netlink_append_nlmsg(sock, hdr->nlmsg_type, hdr->nlmsg_flags, hdr->nlmsg_seq, hdr + 1, hdr->nlmsg_len - sizeof(*hdr));
        at += NLMSG_ALIGN(hdr->nlmsg_len);
    }
    free(out->data);
    memset(out, 0, sizeof(*out));
    return err;
}

// ---- telling what there is

#define NFT_TYPE(msg) ((uint16_t) (NFNL_SUBSYS_NFTABLES_ << 8 | (msg)))

static void tell_table(struct out *out, const struct nf_table *table, uint16_t flags, uint32_t seq, uint32_t gen) {
    const size_t at = message(out, NFT_TYPE(MSG_NEWTABLE), flags, seq, table->family, gen);
    put_text(out, 1, table->name);
    put32(out, 3, (uint32_t) (table->n_chains + table->n_sets + table->n_objects));
    put64(out, 4, table->handle);
    put32(out, 2, table->flags);
    put_blob(out, 6, table->userdata);
    message_end(out, at);
}

static void tell_chain(struct out *out, const struct nf_table *table, const struct nf_chain *chain, uint16_t flags, uint32_t seq, uint32_t gen) {
    const size_t at = message(out, NFT_TYPE(MSG_NEWCHAIN), flags, seq, table->family, gen);
    put_text(out, 1, table->name);
    put_text(out, 3, chain->name);
    put64(out, 2, chain->handle);
    if (chain->base) {
        if (chain->hook_raw != NULL) {
            put(out, 4 | NLA_F_NESTED_NF_, chain->hook_raw->data, chain->hook_raw->len);
        } else {
            const size_t hook = nest(out, 4);
            put32(out, 1, chain->hook);
            put32(out, 2, (uint32_t) chain->priority);
            nest_end(out, hook);
        }
        put32(out, 5, chain->policy);
        put_text(out, 7, chain->type);
        if (chain->counted) {
            const size_t counters = nest(out, 8);
            put64(out, 1, atomic_load(&chain->bytes));
            put64(out, 2, atomic_load(&chain->packets));
            nest_end(out, counters);
        }
    }
    if (chain->flags != 0)
        put32(out, 10, chain->flags);
    put32(out, 6, (uint32_t) chain->n_rules + chain->refs);
    put_blob(out, 12, chain->userdata);
    message_end(out, at);
}

static void tell_verdict(struct out *out, uint16_t type, const struct nf_verdict *verdict) {
    const size_t data = nest(out, type), in = nest(out, 2);
    put32(out, 1, (uint32_t) verdict->code);
    if (verdict->chain[0] != '\0')
        put_text(out, 2, verdict->chain);
    nest_end(out, in);
    nest_end(out, data);
}

static void tell_expr(struct out *out, const struct nf_expr *expr) {
    const size_t elem = nest(out, 1);
    put_text(out, 1, nf_expr_name(expr));
    // What was changed since it was sent: a count, and what was named by a number.
    if (nf_expr_is(expr, "counter")) {
        const size_t data = nest(out, 2);
        put64(out, 1, atomic_load(&expr->bytes));
        put64(out, 2, atomic_load(&expr->packets));
        nest_end(out, data);
    } else if (expr->verdict != NULL) {
        const size_t data = nest(out, 2);
        put32(out, 1, 0);
        tell_verdict(out, 2, expr->verdict);
        nest_end(out, data);
    } else if (nf_expr_is(expr, "lookup")) {
        const size_t data = nest(out, 2);
        put_text(out, 1, expr->name);
        put32(out, 2, expr->sreg < 4 ? 0 : (uint32_t) expr->sreg + 4);
        if (expr->has_dreg)
            put32(out, 3, expr->dreg == 0 ? 0 : (uint32_t) expr->dreg + 4);
        put32(out, 5, expr->flags);
        nest_end(out, data);
    } else if (expr->raw != NULL) {
        put(out, 2 | NLA_F_NESTED_NF_, expr->raw->data, expr->raw->len);
    }
    nest_end(out, elem);
}

static void tell_rule(struct out *out, const struct nf_table *table, const struct nf_chain *chain, int which,
        uint16_t flags, uint32_t seq, uint32_t gen) {
    const struct nf_rule *rule = chain->rules[which];
    const size_t at = message(out, NFT_TYPE(MSG_NEWRULE), flags, seq, table->family, gen);
    put_text(out, 1, table->name);
    put_text(out, 2, chain->name);
    put64(out, 3, rule->handle);
    // (A listing says which comes before it; a notice, by its flags, that it was
    // put at the end.)
    if (which > 0 && (flags & NLM_F_MULTI_))
        put64(out, 6, chain->rules[which - 1]->handle);
    const size_t list = nest(out, 4);
    for (int e = 0; e < rule->n_exprs; e++)
        tell_expr(out, &rule->exprs[e]);
    nest_end(out, list);
    put_blob(out, 7, rule->userdata);
    message_end(out, at);
}

static void tell_set(struct out *out, const struct nf_table *table, const struct nf_set *set, uint16_t flags, uint32_t seq, uint32_t gen) {
    const size_t at = message(out, NFT_TYPE(MSG_NEWSET), flags, seq, table->family, gen);
    put_text(out, 1, table->name);
    put_text(out, 2, set->name);
    put64(out, 16, set->handle);
    if (set->flags != 0)
        put32(out, 3, set->flags);
    put32(out, 4, set->key_type);
    put32(out, 5, set->key_len);
    if (set->flags & NFT_SET_MAP_) {
        put32(out, 6, set->data_type);
        put32(out, 7, set->data_len);
    }
    if (set->object_type != 0)
        put32(out, 15, set->object_type);
    if (set->timeout != 0)
        put64(out, 11, set->timeout);
    if (set->gc != 0)
        put32(out, 12, set->gc);
    if (set->policy != 0)
        put32(out, 8, set->policy);
    put_blob(out, 13, set->userdata);
    if (set->desc != NULL)
        put_blob(out, 9 | NLA_F_NESTED_NF_, set->desc);
    else
        nest_end(out, nest(out, 9));
    message_end(out, at);
}

static void tell_elem(struct out *out, const struct nf_elem *elem) {
    const size_t at = nest(out, 1);
    if (elem->raw != NULL)
        out_raw(out, elem->raw->data, elem->raw->len);
    if (elem->verdict != NULL)
        tell_verdict(out, 2, elem->verdict);
    nest_end(out, at);
}

static void tell_elems(struct out *out, const struct nf_table *table, const struct nf_set *set, uint16_t flags, uint32_t seq, uint32_t gen) {
    int next = 0;
    do {
        const size_t at = message(out, NFT_TYPE(MSG_NEWSETELEM), flags, seq, table->family, gen);
        put_text(out, 1, table->name);
        put_text(out, 2, set->name);
        const size_t list = nest(out, 3);
        for (; next < set->n_elems && !out->failed && out->len - at < DATAGRAM_MAX / 2; next++)
            tell_elem(out, set->elems[next]);
        nest_end(out, list);
        message_end(out, at);
    } while (next < set->n_elems && !out->failed);
}

static void tell_object(struct out *out, const struct nf_table *table, const struct nf_object *object, uint16_t flags, uint32_t seq, uint32_t gen) {
    const size_t at = message(out, NFT_TYPE(MSG_NEWOBJ), flags, seq, table->family, gen);
    put_text(out, 1, table->name);
    put_text(out, 2, object->name);
    put64(out, 6, object->handle);
    put32(out, 3, object->type);
    put32(out, 5, 0);
    put_blob(out, 4 | NLA_F_NESTED_NF_, object->data);
    put_blob(out, 8, object->userdata);
    message_end(out, at);
}

static void tell_generation(struct out *out, uint32_t seq, uint32_t gen) {
    const size_t at = message(out, NFT_TYPE(MSG_NEWGEN), 0, seq, 0, gen);
    put32(out, 1, gen);
    put32(out, 2, current != NULL ? (uint32_t) current->pid : 0);
    char name[16] = "";
    if (current != NULL)
        memcpy(name, current->comm, sizeof(name) - 1);
    put_text(out, 3, name);
    message_end(out, at);
}

// ---- a request to know

struct request {
    const struct nlmsghdr_ *hdr;
    unsigned what;              // the message, of its subsystem
    uint8_t family;
    const void *attrs;
    size_t len;
};

static bool request_read(const struct nlmsghdr_ *hdr, struct request *req) {
    if (hdr->nlmsg_len < sizeof(*hdr) + sizeof(struct nfgenmsg_))
        return false;
    const struct nfgenmsg_ *gen = (const struct nfgenmsg_ *) (hdr + 1);
    *req = (struct request) {
        .hdr = hdr, .what = hdr->nlmsg_type & 0xff, .family = gen->family, .attrs = gen + 1,
        .len = hdr->nlmsg_len - sizeof(*hdr) - sizeof(*gen),
    };
    return true;
}

static int table_named(const struct nf_ruleset *rules, const struct request *req, struct nf_table **out) {
    char name[NFT_NAME_MAX];
    const int err = nf_string(req->attrs, req->len, 1, name, sizeof(name));
    if (err < 0)
        return err == _ENOENT ? _EINVAL : err;
    *out = table_find(rules, req->family, name);
    return *out != NULL ? 0 : _ENOENT;
}

static bool of_family(const struct request *req, const struct nf_table *table) {
    return req->family == 0 || req->family == table->family;
}

// Appends the answer to `out`; a dump's end is the caller's.
static int nft_get(const struct net_nf *nf, const struct request *req, bool dump, struct out *out) {
    const struct nf_ruleset *rules = nf->rules;
    const int n_tables = rules != NULL ? rules->n_tables : 0;
    const uint32_t seq = req->hdr->nlmsg_seq, gen = nf->generation;
    const uint16_t multi = dump ? NLM_F_MULTI_ : 0;
    struct nf_table *table = NULL;
    char name[NFT_NAME_MAX];
    int err;
    switch (req->what) {
        case MSG_GETGEN:
            tell_generation(out, seq, gen);
            return 0;
        case MSG_GETTABLE:
            if (!dump) {
                if ((err = table_named(rules, req, &table)) < 0)
                    return err;
                tell_table(out, table, 0, seq, gen);
                return 0;
            }
            for (int t = 0; t < n_tables; t++)
                if (of_family(req, rules->tables[t]))
                    tell_table(out, rules->tables[t], multi, seq, gen);
            return 0;
        case MSG_GETCHAIN:
            if (!dump) {
                if ((err = table_named(rules, req, &table)) < 0)
                    return err;
                if ((err = nf_string(req->attrs, req->len, 3, name, sizeof(name))) < 0)
                    return err == _ENOENT ? _EINVAL : err;
                const struct nf_chain *chain = nf_chain_find(table, name);
                if (chain == NULL)
                    return _ENOENT;
                tell_chain(out, table, chain, 0, seq, gen);
                return 0;
            }
            for (int t = 0; t < n_tables; t++)
                for (int c = 0; of_family(req, rules->tables[t]) && c < rules->tables[t]->n_chains; c++)
                    tell_chain(out, rules->tables[t], rules->tables[t]->chains[c], multi, seq, gen);
            return 0;
        case MSG_GETRULE:
        case MSG_GETRULE_RESET: {
            char chain_name[NFT_NAME_MAX];
            const bool any_table = nf_string(req->attrs, req->len, 1, name, sizeof(name)) < 0;
            const bool any_chain = nf_string(req->attrs, req->len, 2, chain_name, sizeof(chain_name)) < 0;
            uint64_t handle = 0;
            (void) nf_be64(req->attrs, req->len, 3, &handle);
            if (!dump && (any_table || any_chain))
                return _EINVAL;
            bool told = false;
            for (int t = 0; t < n_tables; t++) {
                table = rules->tables[t];
                if (!of_family(req, table) || (!any_table && strcmp(table->name, name) != 0))
                    continue;
                for (int c = 0; c < table->n_chains; c++) {
                    const struct nf_chain *chain = table->chains[c];
                    if (!any_chain && strcmp(chain->name, chain_name) != 0)
                        continue;
                    for (int r = 0; r < chain->n_rules; r++) {
                        if (!dump && chain->rules[r]->handle != handle)
                            continue;
                        tell_rule(out, table, chain, r, dump ? NLM_F_MULTI_ | NLM_F_APPEND_NF_ : 0, seq, gen);
                        told = true;
                        for (int e = 0; req->what == MSG_GETRULE_RESET && e < chain->rules[r]->n_exprs; e++) {
                            atomic_store(&chain->rules[r]->exprs[e].packets, 0);
                            atomic_store(&chain->rules[r]->exprs[e].bytes, 0);
                        }
                    }
                }
            }
            return dump || told ? 0 : _ENOENT;
        }
        case MSG_GETSET:
            if (netlink_attr_find(req->attrs, req->len, 1) != NULL && (err = table_named(rules, req, &table)) < 0)
                return err;
            if (!dump) {
                if (table == NULL || (err = nf_string(req->attrs, req->len, 2, name, sizeof(name))) < 0)
                    return _EINVAL;
                const struct nf_set *set = nf_set_find(table, name);
                if (set == NULL)
                    return _ENOENT;
                tell_set(out, table, set, 0, seq, gen);
                return 0;
            }
            for (int t = 0; t < n_tables; t++)
                for (int s = 0; of_family(req, rules->tables[t]) && (table == NULL || table == rules->tables[t]) && s < rules->tables[t]->n_sets; s++)
                    tell_set(out, rules->tables[t], rules->tables[t]->sets[s], multi, seq, gen);
            return 0;
        case MSG_GETSETELEM:
        case MSG_GETSETELEM_RESET: {
            if ((err = table_named(rules, req, &table)) < 0)
                return err;
            if ((err = nf_string(req->attrs, req->len, 2, name, sizeof(name))) < 0)
                return _EINVAL;
            const struct nf_set *set = nf_set_find(table, name);
            if (set == NULL)
                return _ENOENT;
            if (dump) {
                tell_elems(out, table, set, multi, seq, gen);
                return 0;
            }
            const struct nlattr_ *list = netlink_attr_find(req->attrs, req->len, 3);
            if (list == NULL)
                return _EINVAL;
            size_t n;
            const uint8_t *in = inside(list, &n);
            for (size_t off = 0; off + sizeof(struct nlattr_) <= n;) {
                const struct nlattr_ *elem = (const struct nlattr_ *) (in + off);
                if (elem->nla_len < sizeof(*elem) || elem->nla_len > n - off)
                    return _EINVAL;
                uint8_t key[NFT_DATA_MAX];
                uint32_t key_len;
                size_t elem_len;
                const void *of = inside(elem, &elem_len);
                if ((err = nf_value(of, elem_len, 1, key, &key_len)) < 0)
                    return err;
                uint32_t work = 0;
                const struct nf_elem *found = key_len == set->key_len ? nf_set_lookup(set, key, &work) : NULL;
                if (found == NULL)
                    return _ENOENT;
                const size_t at = message(out, NFT_TYPE(MSG_NEWSETELEM), 0, seq, table->family, gen);
                put_text(out, 1, table->name);
                put_text(out, 2, set->name);
                const size_t told = nest(out, 3);
                tell_elem(out, found);
                nest_end(out, told);
                message_end(out, at);
                off += NLA_ALIGN(elem->nla_len);
            }
            return 0;
        }
        case MSG_GETOBJ:
        case MSG_GETOBJ_RESET: {
            const bool any_table = nf_string(req->attrs, req->len, 1, name, sizeof(name)) < 0;
            char object_name[NFT_NAME_MAX];
            uint32_t type = 0;
            (void) nf_be32(req->attrs, req->len, 3, &type);
            if (!dump) {
                if ((err = table_named(rules, req, &table)) < 0)
                    return err;
                if (nf_string(req->attrs, req->len, 2, object_name, sizeof(object_name)) < 0)
                    return _EINVAL;
            }
            bool told = false;
            for (int t = 0; t < n_tables; t++) {
                const struct nf_table *of = rules->tables[t];
                if (!of_family(req, of) || (!any_table && strcmp(of->name, name) != 0))
                    continue;
                for (int o = 0; o < of->n_objects; o++) {
                    if ((type != 0 && of->objects[o]->type != type) || (!dump && strcmp(of->objects[o]->name, object_name) != 0))
                        continue;
                    tell_object(out, of, of->objects[o], multi, seq, gen);
                    told = true;
                }
            }
            return dump || told ? 0 : _ENOENT;
        }
        case MSG_GETFLOWTABLE:
            return dump ? 0 : _ENOENT;
        default:
            return _EINVAL;
    }
}

// ---- a request to change something

struct change {
    struct nf_ruleset *rules;       // the copy
    bool restoring;                 // handles are taken as they are told
    struct out echo;
    uint32_t generation;            // that it will be
};

static uint64_t handle_next(const struct change *change, const struct request *req, uint16_t type, uint64_t *last) {
    uint64_t handle = 0;
    if (change->restoring && nf_be64(req->attrs, req->len, type, &handle) && handle != 0) {
        if (handle > *last)
            *last = handle;
        return handle;
    }
    return ++*last;
}

static bool echoed(const struct request *req) {
    return (req->hdr->nlmsg_flags & NLM_F_ECHO_) != 0;
}

static int table_new(struct change *change, const struct request *req) {
    char name[NFT_NAME_MAX];
    int err = nf_string(req->attrs, req->len, 1, name, sizeof(name));
    if (err < 0 || name[0] == '\0')
        return _EINVAL;
    uint32_t flags = 0;
    const bool flagged = nf_be32(req->attrs, req->len, 2, &flags);
    // (A table that goes with the program that made it is a thing of its own.)
    if (flags & ~1u)
        return _EOPNOTSUPP;
    struct nf_table *table = table_find(change->rules, req->family, name);
    if (table != NULL) {
        if (req->hdr->nlmsg_flags & NLM_F_EXCL_NF_)
            return _EEXIST;
        if (req->hdr->nlmsg_flags & NLM_F_REPLACE_NF_)
            return _EOPNOTSUPP;
        if (flagged)
            table->flags = flags;
        return 0;
    }
    table = calloc(1, sizeof(*table));
    if (table == NULL)
        return _ENOMEM;
    memcpy(table->name, name, sizeof(name));
    table->family = req->family;
    table->flags = flags;
    table->handle = handle_next(change, req, 4, &change->rules->last_handle);
    const struct nlattr_ *userdata = netlink_attr_find(req->attrs, req->len, 6);
    if (userdata != NULL)
        table->userdata = nf_blob_of(userdata);
    if (!LIST_ADD(change->rules->tables, change->rules->n_tables, change->rules->room, table)) {
        table_free(table);
        return _ENOMEM;
    }
    if (echoed(req))
        tell_table(&change->echo, table, 0, req->hdr->nlmsg_seq, change->generation);
    return 0;
}

static int table_delete(struct change *change, const struct request *req) {
    char name[NFT_NAME_MAX];
    uint64_t handle = 0;
    const bool named = nf_string(req->attrs, req->len, 1, name, sizeof(name)) == 0;
    const bool numbered = nf_be64(req->attrs, req->len, 4, &handle);
    struct nf_ruleset *rules = change->rules;
    bool gone = false;
    for (int t = rules->n_tables - 1; t >= 0; t--) {
        struct nf_table *table = rules->tables[t];
        if (!of_family(req, table) || (numbered ? table->handle != handle : named && strcmp(table->name, name) != 0))
            continue;
        list_cut(rules->tables, &rules->n_tables, t);
        table_free(table);
        gone = true;
    }
    return gone || (!named && !numbered) ? 0 : _ENOENT;
}

static int chain_new(struct change *change, const struct request *req) {
    struct nf_table *table;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    char name[NFT_NAME_MAX];
    const bool named = (err = nf_string(req->attrs, req->len, 3, name, sizeof(name))) == 0;
    if (err < 0 && err != _ENOENT)
        return err;
    uint64_t handle = 0;
    uint32_t policy = NF_ACCEPT_, flags = 0, id = 0;
    const bool policied = nf_be32(req->attrs, req->len, 5, &policy);
    (void) nf_be32(req->attrs, req->len, 10, &flags);
    (void) nf_be32(req->attrs, req->len, 11, &id);
    if (policied && policy != NF_ACCEPT_ && policy != NF_DROP_)
        return _EINVAL;
    const struct nlattr_ *hook = netlink_attr_find(req->attrs, req->len, 4);
    const struct nlattr_ *counters = netlink_attr_find(req->attrs, req->len, 8);
    struct nf_chain *chain = NULL;
    if (!change->restoring && nf_be64(req->attrs, req->len, 2, &handle)) {
        for (int c = 0; chain == NULL && c < table->n_chains; c++)
            if (table->chains[c]->handle == handle)
                chain = table->chains[c];
        if (chain == NULL)
            return _ENOENT;
    } else if (named) {
        chain = nf_chain_find(table, name);
    } else if (id == 0 || !(flags & 4)) {
        return _EINVAL;
    }
    if (chain != NULL) {
        if (req->hdr->nlmsg_flags & NLM_F_EXCL_NF_)
            return _EEXIST;
        if (req->hdr->nlmsg_flags & NLM_F_REPLACE_NF_)
            return _EOPNOTSUPP;
        if ((policied && !chain->base) || (hook != NULL && !chain->base))
            return hook != NULL ? _EEXIST : _EOPNOTSUPP;
        if (handle != 0 && named && strcmp(chain->name, name) != 0) {
            // Another name for it, and those that jump to it go on doing so.
            if (nf_chain_find(table, name) != NULL)
                return _EEXIST;
            if (chain->refs != 0)
                return _EBUSY;
            names_cut(&table->chain_names, chain->name);
            memcpy(chain->name, name, sizeof(name));
            if (!names_add(&table->chain_names, chain))
                return _ENOMEM;
        }
        if (policied)
            chain->policy = policy;
        if (id != 0)
            chain->id = id;
    } else {
        chain = calloc(1, sizeof(*chain));
        if (chain == NULL)
            return _ENOMEM;
        chain->id = id;
        chain->flags = flags & ~1u;
        chain->policy = policy;
        chain->handle = handle_next(change, req, 2, &table->last_handle);
        if (named)
            memcpy(chain->name, name, sizeof(name));
        else
            snprintf(chain->name, sizeof(chain->name), "__chain%llu", (unsigned long long) chain->handle);
        err = 0;
        if (hook != NULL) {
            size_t n;
            const void *in = inside(hook, &n);
            uint32_t priority;
            chain->base = true;
            chain->flags |= 1;
            if (nf_string(req->attrs, req->len, 7, chain->type, sizeof(chain->type)) < 0)
                strcpy(chain->type, "filter");
            const bool nat = strcmp(chain->type, "nat") == 0;
            const bool ip = req->family == NFPROTO_INET_ || req->family == NFPROTO_IPV4_ || req->family == NFPROTO_IPV6_;
            if (!nf_be32(in, n, 1, &chain->hook) || !nf_be32(in, n, 2, &priority))
                err = _ENOENT;
            else if ((!nat && strcmp(chain->type, "filter") != 0 && strcmp(chain->type, "route") != 0) || (!ip && strcmp(chain->type, "filter") != 0))
                err = _ENOENT;
            else if (chain->hook > (ip ? NET_NF_HOOKS - 1u : 6u) || (nat && chain->hook == NET_NF_FORWARD) ||
                    (strcmp(chain->type, "route") == 0 && chain->hook != NET_NF_OUTPUT))
                err = _EOPNOTSUPP;
            else
                chain->priority = (int32_t) priority;
            // (A nat chain's place among the hooks has bounds of its own.)
            if (err == 0 && nat && chain->priority <= -200)
                err = _EOPNOTSUPP;
            if (err == 0)
                chain->hook_raw = blob_new(in, n);
        } else if (policied && !change->restoring) {
            err = _EOPNOTSUPP;
        }
        const struct nlattr_ *userdata = netlink_attr_find(req->attrs, req->len, 12);
        if (userdata != NULL)
            chain->userdata = nf_blob_of(userdata);
        if (err < 0) {
            chain_free(chain);
            return err;
        }
        if (!table_add_chain(table, chain))
            return _ENOMEM;
        if (chain_unnamed(chain))
            chain_idle(table, chain);
    }
    if (counters != NULL) {
        size_t n;
        const void *in = inside(counters, &n);
        uint64_t count;
        chain->counted = true;
        if (nf_be64(in, n, 1, &count))
            atomic_store(&chain->bytes, count);
        if (nf_be64(in, n, 2, &count))
            atomic_store(&chain->packets, count);
    }
    if (echoed(req))
        tell_chain(&change->echo, table, chain, 0, req->hdr->nlmsg_seq, change->generation);
    return 0;
}

static int chain_delete(struct change *change, const struct request *req) {
    struct nf_table *table;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    char name[NFT_NAME_MAX];
    uint64_t handle = 0;
    const bool numbered = nf_be64(req->attrs, req->len, 2, &handle);
    if (!numbered && nf_string(req->attrs, req->len, 3, name, sizeof(name)) < 0) {
        // All that can go: the ones nothing jumps to, until there are no more.
        for (int c = 0; c < table->n_chains; c++)
            chain_idle(table, table->chains[c]);
        table_sweep(table, true);
        return 0;
    }
    for (int c = 0; c < table->n_chains; c++) {
        struct nf_chain *chain = table->chains[c];
        if (numbered ? chain->handle != handle : strcmp(chain->name, name) != 0)
            continue;
        if (((req->hdr->nlmsg_flags & NLM_F_NONREC_NF_) && chain->n_rules != 0) || chain->refs != 0)
            return _EBUSY;
        chain_drop(table, chain);
        for (struct nf_chain **at = &table->idle_chains; *at != NULL; at = &(*at)->idle_next)
            if (*at == chain) {
                *at = chain->idle_next;
                break;
            }
        list_cut(table->chains, &table->n_chains, c);
        chain_free(chain);
        return 0;
    }
    return _ENOENT;
}

// How deep it goes below, and how many jumps a packet can come to there, each chain
// and set looked at once. A loop is one that goes too deep.
static int chain_weigh(const struct nf_table *table, struct nf_chain *chain, int level);

static int verdict_weigh(const struct nf_table *table, const struct nf_verdict *verdict, int level, int *height, uint32_t *jumps) {
    struct nf_chain *to = verdict != NULL && verdict->chain[0] != '\0' ? nf_chain_find(table, verdict->chain) : NULL;
    if (to == NULL)
        return 0;
    const int err = chain_weigh(table, to, level + 1);
    if (err < 0)
        return err;
    if (*height < to->height + 1)
        *height = to->height + 1;
    if (*jumps < to->jumps + 1)
        *jumps = to->jumps + 1;
    return 0;
}

static int chain_weigh(const struct nf_table *table, struct nf_chain *chain, int level) {
    if (level + (chain->height != 0 ? chain->height : 1) > NFT_DEPTH_MAX)
        return _EMLINK;
    if (chain->height != 0)
        return 0;
    int height = 1, err = 0;
    uint32_t jumps = 0;
    for (int r = 0; r < chain->n_rules; r++) {
        const struct nf_rule *rule = chain->rules[r];
        for (int e = 0; e < rule->n_exprs; e++) {
            const struct nf_expr *expr = &rule->exprs[e];
            uint32_t more = 0;
            if ((err = verdict_weigh(table, expr->verdict, level, &height, &more)) < 0)
                return err;
            struct nf_set *set = expr->has_dreg && expr->dreg == 0 && nf_expr_is(expr, "lookup") ? nf_set_find(table, expr->name) : NULL;
            if (set != NULL) {
                if (set->height == 0) {
                    int below = 1;
                    set->jumps = 0;
                    for (int i = 0; i < set->n_elems; i++)
                        if ((err = verdict_weigh(table, set->elems[i]->verdict, level, &below, &set->jumps)) < 0)
                            return err;
                    set->height = below;
                }
                if (level + set->height > NFT_DEPTH_MAX)
                    return _EMLINK;
                if (height < set->height)
                    height = set->height;
                more = set->jumps;
            }
            if ((jumps += more) > NFT_JUMPS_MAX)
                return _EMLINK;
        }
    }
    chain->height = height;
    chain->jumps = jumps;
    return 0;
}

// Do the chains that are asked come to an end?
static int ruleset_weigh(const struct nf_ruleset *rules) {
    for (int t = 0; t < rules->n_tables; t++) {
        const struct nf_table *table = rules->tables[t];
        uint32_t jumps = 0;
        for (int c = 0; c < table->n_chains; c++) {
            if (!table->chains[c]->base)
                continue;
            const int err = chain_weigh(table, table->chains[c], 0);
            if (err < 0)
                return err;
            if ((jumps += table->chains[c]->jumps) > NFT_JUMPS_MAX)
                return _EMLINK;
        }
    }
    return 0;
}

// The chain a verdict goes to, which may be named by its number in the batch.
static int verdict_resolve(const struct nf_table *table, struct nf_verdict *verdict, uint32_t id) {
    if (verdict->code != NFT_JUMP_ && verdict->code != NFT_GOTO_)
        return 0;
    const struct nf_chain *to = verdict->chain[0] != '\0' ? nf_chain_find(table, verdict->chain) : NULL;
    for (int c = 0; to == NULL && id != 0 && c < table->n_chains; c++)
        if (table->chains[c]->id == id)
            to = table->chains[c];
    if (to == NULL)
        return _ENOENT;
    if (to->base)
        return _EOPNOTSUPP;
    memcpy(verdict->chain, to->name, sizeof(verdict->chain));
    return 0;
}

static int rule_parse(const struct nf_table *table, const struct request *req, struct nf_rule **out) {
    const struct nlattr_ *list = netlink_attr_find(req->attrs, req->len, 4);
    size_t n = 0;
    const uint8_t *in = list != NULL ? inside(list, &n) : NULL;
    int count = 0;
    for (size_t off = 0; off + sizeof(struct nlattr_) <= n; count++) {
        const struct nlattr_ *elem = (const struct nlattr_ *) (in + off);
        if (elem->nla_len < sizeof(*elem) || elem->nla_len > n - off || count == 128)
            return _EINVAL;
        off += NLA_ALIGN(elem->nla_len);
    }
    struct nf_rule *rule = calloc(1, sizeof(*rule) + (size_t) count * sizeof(rule->exprs[0]));
    if (rule == NULL)
        return _ENOMEM;
    atomic_init(&rule->refs, 1);
    int err = 0;
    for (size_t off = 0; err == 0 && rule->n_exprs < count;) {
        const struct nlattr_ *elem = (const struct nlattr_ *) (in + off);
        size_t len;
        const void *of = inside(elem, &len);
        char name[64];
        struct nf_expr *expr = &rule->exprs[rule->n_exprs++];
        if (nf_string(of, len, 1, name, sizeof(name)) < 0) {
            err = _EINVAL;
            rule->n_exprs--;
            break;
        }
        err = nf_expr_parse(expr, name, netlink_attr_find(of, len, 2));
        if (err == 0 && expr->verdict != NULL)
            err = verdict_resolve(table, expr->verdict, expr->key);
        if (err == 0 && nf_expr_is(expr, "lookup")) {
            const struct nf_set *set = nf_set_find(table, expr->name);
            for (int s = 0; set == NULL && expr->key != 0 && s < table->n_sets; s++)
                if (table->sets[s]->id == expr->key)
                    set = table->sets[s];
            if (set == NULL)
                err = _ENOENT;
            else if (expr->has_dreg && (expr->invert || !(set->flags & NFT_SET_MAP_)))
                err = _EINVAL;
            else if ((err = nf_lookup_fits(expr, set)) == 0)
                memcpy(expr->name, set->name, sizeof(expr->name));
        }
        off += NLA_ALIGN(elem->nla_len);
    }
    const struct nlattr_ *userdata = netlink_attr_find(req->attrs, req->len, 7);
    if (err == 0 && userdata != NULL)
        rule->userdata = nf_blob_of(userdata);
    if (err < 0) {
        rule_release(rule);
        return err;
    }
    (void) nf_be32(req->attrs, req->len, 9, &rule->id);
    *out = rule;
    return 0;
}

static int rule_chain(const struct nf_table *table, const struct request *req, struct nf_chain **out) {
    char name[NFT_NAME_MAX];
    uint32_t id;
    *out = NULL;
    if (nf_string(req->attrs, req->len, 2, name, sizeof(name)) == 0) {
        *out = nf_chain_find(table, name);
        return *out != NULL ? 0 : _ENOENT;
    }
    if (nf_be32(req->attrs, req->len, 11, &id)) {
        for (int c = 0; *out == NULL && c < table->n_chains; c++)
            if (table->chains[c]->id == id && id != 0)
                *out = table->chains[c];
        return *out != NULL ? 0 : _ENOENT;
    }
    return _EINVAL;
}

// (From both ends, for it is mostly one of those.)
static int rule_at(const struct nf_chain *chain, uint64_t handle) {
    for (int r = 0, last = chain->n_rules - 1; r <= last; r++, last--) {
        if (chain->rules[r]->handle == handle)
            return r;
        if (chain->rules[last]->handle == handle)
            return last;
    }
    return -1;
}

// Room for one more there, or false. The fewer of the others move.
static bool rules_part(struct nf_chain *chain, int at) {
    const int n = chain->n_rules;
    const bool before = at < n - at;
    if (before ? chain->front == 0 : chain->front + n == chain->room) {
        const int room = 3 * n + 8, front = n + 4;
        struct nf_rule **more = malloc((size_t) room * sizeof(*more));
        if (more == NULL)
            return false;
        if (n != 0)
            memcpy(more + front, chain->rules, (size_t) n * sizeof(*more));
        if (chain->rules != NULL)
            free(chain->rules - chain->front);
        chain->rules = more + front;
        chain->room = room;
        chain->front = front;
    }
    if (before) {
        memmove(chain->rules - 1, chain->rules, (size_t) at * sizeof(chain->rules[0]));
        chain->rules--;
        chain->front--;
    } else {
        memmove(chain->rules + at + 1, chain->rules + at, (size_t) (n - at) * sizeof(chain->rules[0]));
    }
    chain->n_rules++;
    return true;
}

static void rules_close(struct nf_chain *chain, int at) {
    if (at >= chain->n_rules / 2) {
        list_cut(chain->rules, &chain->n_rules, at);
        return;
    }
    memmove(chain->rules + 1, chain->rules, (size_t) at * sizeof(chain->rules[0]));
    chain->rules++;
    chain->front++;
    chain->n_rules--;
}

static int rule_new(struct change *change, const struct request *req) {
    struct nf_table *table;
    struct nf_chain *chain;
    int err = table_named(change->rules, req, &table);
    if (err == 0)
        err = rule_chain(table, req, &chain);
    if (err < 0)
        return err;
    const uint16_t flags = req->hdr->nlmsg_flags;
    uint64_t handle = 0;
    uint32_t id;
    int at = -1, position = -1;
    if (!change->restoring && nf_be64(req->attrs, req->len, 3, &handle)) {
        if ((at = rule_at(chain, handle)) < 0)
            return _ENOENT;
        if (flags & NLM_F_EXCL_NF_)
            return _EEXIST;
        if (!(flags & NLM_F_REPLACE_NF_))
            return _EOPNOTSUPP;
    } else {
        if (!(flags & NLM_F_CREATE_NF_) || (flags & NLM_F_REPLACE_NF_))
            return _EINVAL;
        if (nf_be64(req->attrs, req->len, 6, &handle)) {
            if ((position = rule_at(chain, handle)) < 0)
                return _ENOENT;
        } else if (nf_be32(req->attrs, req->len, 10, &id)) {
            for (int r = 0; r < chain->n_rules; r++)
                if (chain->rules[r]->id == id && id != 0)
                    position = r;
            if (position < 0)
                return _ENOENT;
        }
    }
    struct nf_rule *rule = NULL;
    if ((err = rule_parse(table, req, &rule)) < 0)
        return err;
    rule->handle = handle_next(change, req, 3, &table->last_handle);
    if (at >= 0) {
        struct nf_rule *was = chain->rules[at];
        chain->rules[at] = rule;
        rule_count(table, rule, 1);
        rule_drop(table, was);
    } else {
        if (flags & NLM_F_APPEND_NF_)
            at = position >= 0 ? position + 1 : chain->n_rules;
        else
            at = position >= 0 ? position : 0;
        if (!rules_part(chain, at)) {
            rule_release(rule);
            return _ENOMEM;
        }
        chain->rules[at] = rule;
        rule_count(table, rule, 1);
    }
    if (echoed(req))
        tell_rule(&change->echo, table, chain, at, req->hdr->nlmsg_flags & (NLM_F_APPEND_NF_ | NLM_F_REPLACE_NF_), req->hdr->nlmsg_seq, change->generation);
    return 0;
}

static int rule_delete(struct change *change, const struct request *req) {
    struct nf_table *table;
    struct nf_chain *chain = NULL;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    if (netlink_attr_find(req->attrs, req->len, 2) != NULL && (err = rule_chain(table, req, &chain)) < 0)
        return err;
    uint64_t handle;
    uint32_t id;
    if (chain != NULL && (nf_be64(req->attrs, req->len, 3, &handle) || nf_be32(req->attrs, req->len, 9, &id))) {
        int at = -1;
        if (netlink_attr_find(req->attrs, req->len, 3) != NULL)
            at = rule_at(chain, handle);
        else
            for (int r = 0; r < chain->n_rules; r++)
                if (chain->rules[r]->id == id && id != 0)
                    at = r;
        if (at < 0)
            return _ENOENT;
        rule_drop(table, chain->rules[at]);
        rules_close(chain, at);
        return 0;
    }
    // Every one of the chain, or of the table.
    for (int c = 0; c < table->n_chains; c++) {
        if (chain != NULL && table->chains[c] != chain)
            continue;
        for (int r = 0; r < table->chains[c]->n_rules; r++)
            rule_drop(table, table->chains[c]->rules[r]);
        table->chains[c]->n_rules = 0;
    }
    return 0;
}

static int set_new(struct change *change, const struct request *req) {
    struct nf_table *table;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    char name[NFT_NAME_MAX];
    uint32_t key_len = 0;
    if (nf_string(req->attrs, req->len, 2, name, sizeof(name)) < 0 || name[0] == '\0' || !nf_be32(req->attrs, req->len, 5, &key_len) ||
            key_len == 0 || key_len > NFT_DATA_MAX)
        return _EINVAL;
    uint32_t id = 0;
    (void) nf_be32(req->attrs, req->len, 10, &id);
    struct nf_set *set = nf_set_find(table, name);
    if (set != NULL) {
        if (req->hdr->nlmsg_flags & NLM_F_EXCL_NF_)
            return _EEXIST;
        if (req->hdr->nlmsg_flags & NLM_F_REPLACE_NF_)
            return _EOPNOTSUPP;
        set->id = id;
        return set->key_len == key_len ? 0 : _EEXIST;
    }
    if (!(req->hdr->nlmsg_flags & NLM_F_CREATE_NF_))
        return _ENOENT;
    const char *number = strstr(name, "%d");
    if (number != NULL) {
        // The first number that makes a name there is not, after the last one.
        char made[NFT_NAME_MAX + 16];
        uint32_t *next = &table->number_next[hash_bytes(name, strlen(name), 1) % 8];
        do
            snprintf(made, sizeof(made), "%.*s%u%s", (int) (number - name), name, (*next)++ & 0x7fffffff, number + 2);
        while (strlen(made) < sizeof(name) && nf_set_find(table, made) != NULL);
        if (strlen(made) >= sizeof(name))
            return _EINVAL;
        strcpy(name, made);
    }
    set = calloc(1, sizeof(*set));
    if (set == NULL)
        return _ENOMEM;
    memcpy(set->name, name, sizeof(name));
    set->id = id;
    set->key_len = key_len;
    (void) nf_be32(req->attrs, req->len, 3, &set->flags);
    (void) nf_be32(req->attrs, req->len, 4, &set->key_type);
    (void) nf_be32(req->attrs, req->len, 6, &set->data_type);
    (void) nf_be32(req->attrs, req->len, 7, &set->data_len);
    (void) nf_be32(req->attrs, req->len, 8, &set->policy);
    (void) nf_be32(req->attrs, req->len, 12, &set->gc);
    (void) nf_be32(req->attrs, req->len, 15, &set->object_type);
    (void) nf_be64(req->attrs, req->len, 11, &set->timeout);
    if ((set->flags & NFT_SET_MAP_) && set->data_type != NFT_DATA_VERDICT_ && (set->data_len == 0 || set->data_len > NFT_DATA_MAX)) {
        set_free(set);
        return _EINVAL;
    }
    const struct nlattr_ *desc = netlink_attr_find(req->attrs, req->len, 9), *userdata = netlink_attr_find(req->attrs, req->len, 13);
    if (userdata != NULL)
        set->userdata = nf_blob_of(userdata);
    if (desc != NULL) {
        set->desc = nf_blob_of(desc);
        size_t n;
        const void *in = inside(desc, &n);
        const struct nlattr_ *concat = netlink_attr_find(in, n, 2);
        const uint8_t *fields = concat != NULL ? inside(concat, &n) : NULL;
        for (size_t off = 0; fields != NULL && off + sizeof(struct nlattr_) <= n && set->n_fields < 16;) {
            const struct nlattr_ *field = (const struct nlattr_ *) (fields + off);
            if (field->nla_len < sizeof(*field) || field->nla_len > n - off)
                break;
            size_t len;
            const void *of = inside(field, &len);
            uint32_t bytes = 0;
            if (nf_be32(of, len, 1, &bytes) && bytes != 0 && bytes <= 16)
                set->fields[set->n_fields++] = (uint8_t) bytes;
            off += NLA_ALIGN(field->nla_len);
        }
    }
    set->handle = handle_next(change, req, 16, &table->last_handle);
    if (!table_add_set(table, set))
        return _ENOMEM;
    set_idle(table, set);
    if (echoed(req))
        tell_set(&change->echo, table, set, 0, req->hdr->nlmsg_seq, change->generation);
    return 0;
}

static int set_delete(struct change *change, const struct request *req) {
    struct nf_table *table;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    char name[NFT_NAME_MAX];
    uint64_t handle = 0;
    const bool numbered = nf_be64(req->attrs, req->len, 16, &handle);
    if (!numbered && nf_string(req->attrs, req->len, 2, name, sizeof(name)) < 0)
        return _EINVAL;
    for (int s = 0; s < table->n_sets; s++) {
        struct nf_set *set = table->sets[s];
        if (numbered ? set->handle != handle : strcmp(set->name, name) != 0)
            continue;
        if (set->refs != 0)
            return _EBUSY;
        set_drop(table, set);
        for (struct nf_set **at = &table->idle_sets; *at != NULL; at = &(*at)->idle_next)
            if (*at == set) {
                *at = set->idle_next;
                break;
            }
        list_cut(table->sets, &table->n_sets, s);
        set_free(set);
        return 0;
    }
    return _ENOENT;
}

static int elem_parse(const struct nf_table *table, const struct nf_set *set, const struct nlattr_ *attr, bool to_add, struct nf_elem **out) {
    size_t n;
    const void *in = inside(attr, &n);
    struct nf_elem *elem = calloc(1, sizeof(*elem));
    if (elem == NULL)
        return _ENOMEM;
    atomic_init(&elem->refs, 1);
    (void) nf_be32(in, n, 3, &elem->flags);
    uint32_t len = 0;
    int err = 0;
    const uint32_t both = NFT_SET_ELEM_INTERVAL_END_ | NFT_SET_ELEM_CATCHALL_;
    if (elem->flags & ~both)
        err = _EOPNOTSUPP;
    else if ((elem->flags & both) == both || ((elem->flags & NFT_SET_ELEM_INTERVAL_END_) && !(set->flags & NFT_SET_INTERVAL_)))
        err = _EINVAL;
    if (err == 0 && !(elem->flags & NFT_SET_ELEM_CATCHALL_)) {
        err = nf_value(in, n, 1, elem->key, &len);
        if (err == 0 && len != set->key_len)
            err = _EINVAL;
    }
    if (err == 0 && netlink_attr_find(in, n, 10) != NULL) {
        elem->has_end = true;
        err = nf_value(in, n, 10, elem->key_end, &len);
        if (err == 0 && len != set->key_len)
            err = _EINVAL;
    }
    const struct nlattr_ *data = netlink_attr_find(in, n, 2);
    if (err == 0 && to_add && (set->flags & NFT_SET_MAP_) && !(elem->flags & NFT_SET_ELEM_INTERVAL_END_)) {
        uint32_t id = 0;
        if (data == NULL) {
            err = _EINVAL;
        } else if (set->data_type == NFT_DATA_VERDICT_) {
            err = nf_verdict_parse(data, &elem->verdict, &id);
            if (err == 0)
                err = verdict_resolve(table, elem->verdict, id);
        } else {
            err = nf_value(in, n, 2, elem->data, &len);
            if (err == 0 && len != set->data_len)
                err = _EINVAL;
        }
    }
    // Kept to be told, less a verdict, which is told from what it came to.
    struct out raw = {0};
    for (size_t off = 0; err == 0 && off + sizeof(struct nlattr_) <= n;) {
        const struct nlattr_ *each = (const struct nlattr_ *) ((const uint8_t *) in + off);
        if (each->nla_len < sizeof(*each) || each->nla_len > n - off)
            break;
        if (!(elem->verdict != NULL && (each->nla_type & 0x3fff) == 2))
            out_raw(&raw, each, each->nla_len);
        off += NLA_ALIGN(each->nla_len);
    }
    if (err == 0 && (raw.failed || (elem->raw = blob_new(raw.data, raw.len)) == NULL))
        err = _ENOMEM;
    free(raw.data);
    if (err < 0) {
        elem_release(elem);
        return err;
    }
    *out = elem;
    return 0;
}

static int elems_change(struct change *change, const struct request *req, bool add, bool may_be_gone) {
    struct nf_table *table;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    char name[NFT_NAME_MAX];
    uint32_t id = 0;
    (void) nf_be32(req->attrs, req->len, 4, &id);
    if (nf_string(req->attrs, req->len, 2, name, sizeof(name)) < 0)
        return _EINVAL;
    struct nf_set *set = nf_set_find(table, name);
    for (int s = 0; add && set == NULL && id != 0 && s < table->n_sets; s++)
        if (table->sets[s]->id == id)
            set = table->sets[s];
    if (set == NULL)
        return _ENOENT;
    const struct nlattr_ *list = netlink_attr_find(req->attrs, req->len, 3);
    if (list == NULL) {
        if (add)
            return _EINVAL;
        for (int e = 0; e < set->n_elems; e++)
            elem_drop(table, set->elems[e]);
        set->n_elems = set->n_ranges = 0;
        set->rest = NULL;
        set_unsort(set);
        free(set->index);
        set->index = NULL;
        set->index_room = set->index_used = 0;
        return 0;
    }
    size_t n;
    const uint8_t *in = inside(list, &n);
    int left_out = 0;
    for (size_t off = 0; off + sizeof(struct nlattr_) <= n;) {
        const struct nlattr_ *attr = (const struct nlattr_ *) (in + off);
        if (attr->nla_len < sizeof(*attr) || attr->nla_len > n - off)
            return _EINVAL;
        struct nf_elem *elem;
        if ((err = elem_parse(table, set, attr, add, &elem)) < 0) {
            // (Of a saved session's the others are still good.)
            if (!change->restoring)
                return err;
            if (left_out == 0)
                left_out = err;
            off += NLA_ALIGN(attr->nla_len);
            continue;
        }
        const int at = elem_at(set, elem);
        if (add && at < 0) {
            if (!set_add(set, elem)) {
                elem_release(elem);
                return _ENOMEM;
            }
            verdict_count(table, elem->verdict, 1);
        } else {
            if (add) {
                const struct nf_elem *was = set->elems[at];
                const bool same = memcmp(was->data, elem->data, sizeof(was->data)) == 0 && (was->verdict == NULL) == (elem->verdict == NULL) &&
                    (was->verdict == NULL || (was->verdict->code == elem->verdict->code && strcmp(was->verdict->chain, elem->verdict->chain) == 0));
                err = (req->hdr->nlmsg_flags & NLM_F_EXCL_NF_) ? _EEXIST : same ? 0 : _EBUSY;
            } else if (at >= 0) {
                elem_drop(table, set_cut(set, at));
            } else if (!may_be_gone) {
                err = _ENOENT;
            }
            elem_release(elem);
            if (err < 0)
                return err;
        }
        off += NLA_ALIGN(attr->nla_len);
    }
    return left_out;
}

static int object_change(struct change *change, const struct request *req, bool add) {
    struct nf_table *table;
    int err = table_named(change->rules, req, &table);
    if (err < 0)
        return err;
    char name[NFT_NAME_MAX];
    uint32_t type = 0;
    uint64_t handle = 0;
    const bool named = nf_string(req->attrs, req->len, 2, name, sizeof(name)) == 0;
    const bool numbered = !add && nf_be64(req->attrs, req->len, 6, &handle);
    if (!nf_be32(req->attrs, req->len, 3, &type) || (!named && !numbered))
        return _EINVAL;
    int at = -1;
    for (int o = 0; o < table->n_objects; o++)
        if (table->objects[o]->type == type && (numbered ? table->objects[o]->handle == handle : strcmp(table->objects[o]->name, name) == 0))
            at = o;
    if (!add) {
        if (at < 0)
            return _ENOENT;
        object_release(table->objects[at]);
        list_cut(table->objects, &table->n_objects, at);
        return 0;
    }
    if (at >= 0)
        return (req->hdr->nlmsg_flags & NLM_F_EXCL_NF_) ? _EEXIST : 0;
    // Counters, quotas and limits, which only have a name of their own.
    if (type != 1 && type != 2 && type != 4)
        return _EOPNOTSUPP;
    const struct nlattr_ *data = netlink_attr_find(req->attrs, req->len, 4), *userdata = netlink_attr_find(req->attrs, req->len, 8);
    if (data == NULL)
        return _EINVAL;
    struct nf_object *object = calloc(1, sizeof(*object));
    if (object == NULL)
        return _ENOMEM;
    atomic_init(&object->refs, 1);
    memcpy(object->name, name, sizeof(name));
    object->type = type;
    object->handle = handle_next(change, req, 6, &table->last_handle);
    object->data = nf_blob_of(data);
    if (userdata != NULL)
        object->userdata = nf_blob_of(userdata);
    if (!LIST_ADD(table->objects, table->n_objects, table->room_objects, object)) {
        object_release(object);
        return _ENOMEM;
    }
    return 0;
}

static int nft_change(struct change *change, const struct request *req) {
    const uint8_t f = req->family;
    if (f != NFPROTO_INET_ && f != NFPROTO_IPV4_ && f != NFPROTO_IPV6_ && f != NFPROTO_ARP_ && f != NFPROTO_BRIDGE_ && f != NFPROTO_NETDEV_ &&
            !(f == 0 && (req->what == MSG_DELTABLE || req->what == MSG_DESTROYTABLE)))
        return _EOPNOTSUPP;
    int err;
    switch (req->what) {
        case MSG_NEWTABLE: return table_new(change, req);
        case MSG_NEWCHAIN: return chain_new(change, req);
        case MSG_NEWRULE: return rule_new(change, req);
        case MSG_NEWSET: return set_new(change, req);
        case MSG_NEWSETELEM: return elems_change(change, req, true, false);
        case MSG_NEWOBJ: return object_change(change, req, true);
        case MSG_DELTABLE: return table_delete(change, req);
        case MSG_DELCHAIN: return chain_delete(change, req);
        case MSG_DELRULE: return rule_delete(change, req);
        case MSG_DELSET: return set_delete(change, req);
        case MSG_DELSETELEM: return elems_change(change, req, false, false);
        case MSG_DELOBJ: return object_change(change, req, false);
        // The same, if it is there.
        case MSG_DESTROYTABLE: err = table_delete(change, req); break;
        case MSG_DESTROYCHAIN: err = chain_delete(change, req); break;
        case MSG_DESTROYRULE: err = rule_delete(change, req); break;
        case MSG_DESTROYSET: err = set_delete(change, req); break;
        case MSG_DESTROYSETELEM: err = elems_change(change, req, false, true); break;
        case MSG_DESTROYOBJ: err = object_change(change, req, false); break;
        case MSG_DESTROYFLOWTABLE: return 0;
        case MSG_DELFLOWTABLE: return _ENOENT;
        case MSG_NEWFLOWTABLE: return _EOPNOTSUPP;
        default: return _EINVAL;
    }
    return err == _ENOENT ? 0 : err;
}

static int by_priority(const void *a, const void *b) {
    const struct nf_at_hook *one = a, *other = b;
    const int32_t p = one->chain->priority, q = other->chain->priority;
    return p != q ? (p < q ? -1 : 1) : one->made - other->made;
}

// As it will be asked: without what nobody has any more, and the numbers of the batch,
// with its chains in their order; those alike in the order they were made.
static bool ruleset_settle(struct nf_ruleset *rules) {
    int n[NET_NF_HOOKS] = {0};
    for (int t = 0; t < rules->n_tables; t++) {
        struct nf_table *table = rules->tables[t];
        table_sweep(table, false);
        for (int s = 0; s < table->n_sets; s++) {
            table->sets[s]->id = 0;
            set_sort(table->sets[s]);
        }
        const bool ip = table->family == NFPROTO_INET_ || table->family == NFPROTO_IPV4_ || table->family == NFPROTO_IPV6_;
        for (int c = 0; c < table->n_chains; c++) {
            struct nf_chain *chain = table->chains[c];
            chain->id = 0;
            for (int r = 0; r < chain->n_rules; r++)
                chain->rules[r]->id = 0;
            if (!ip || !chain->base)
                continue;
            struct nf_hook_chains *at = &rules->hooks[chain->hook];
            const int had = n[chain->hook]++;
            if (had == at->n) {
                struct nf_at_hook *more = realloc(at->list, (size_t) (had * 2 + 4) * sizeof(*more));
                if (more == NULL)
                    return false;
                at->list = more;
                at->n = had * 2 + 4;
            }
            at->list[had] = (struct nf_at_hook) {.table = table, .chain = chain, .made = had};
        }
    }
    for (int h = 0; h < NET_NF_HOOKS; h++) {
        rules->hooks[h].n = n[h];
        if (n[h] > 1)
            qsort(rules->hooks[h].list, (size_t) n[h], sizeof(rules->hooks[h].list[0]), by_priority);
    }
    return true;
}

// By who has nf->changing. False when there is no memory for it, and it is as it was.
static bool ruleset_replace(struct net_nf *nf, struct nf_ruleset *rules) {
    if (!ruleset_settle(rules)) {
        ruleset_free(rules);
        return false;
    }
    lock(&nf_lock, 0);
    // What was counted since the copy was made is counted.
    for (int t = 0; t < rules->n_tables; t++)
        for (int c = 0; c < rules->tables[t]->n_chains; c++) {
            struct nf_chain *chain = rules->tables[t]->chains[c];
            if (chain->was != NULL) {
                atomic_fetch_add(&chain->packets, atomic_load(&chain->was->packets) - chain->was_packets);
                atomic_fetch_add(&chain->bytes, atomic_load(&chain->was->bytes) - chain->was_bytes);
            }
            chain->was = NULL;
        }
    struct nf_ruleset *before = nf->rules;
    nf->rules = rules;
    nf->generation++;
    if (nf->generation == 0)
        nf->generation = 1;
    unsigned hooks = 0;
    for (int h = 0; h < NET_NF_HOOKS; h++)
        hooks |= rules->hooks[h].n != 0 ? 1u << h : 0;
    atomic_store(&nf->hooks, hooks);
    unlock(&nf_lock);
    ruleset_free(before);
    return true;
}

// ---- datagrams

static const struct nlmsghdr_ *next_message(const void *req, size_t len, size_t *off) {
    if (*off + sizeof(struct nlmsghdr_) > len)
        return NULL;
    const struct nlmsghdr_ *hdr = (const struct nlmsghdr_ *) ((const uint8_t *) req + *off);
    if (hdr->nlmsg_len < sizeof(*hdr) || hdr->nlmsg_len > len - *off)
        return NULL;
    *off += NLMSG_ALIGN(hdr->nlmsg_len);
    return hdr;
}

static int batch_message(struct change *change, const struct nlmsghdr_ *hdr) {
    struct request req;
    if (hdr->nlmsg_type == NFNL_MSG_BATCH_BEGIN_ || !request_read(hdr, &req) || !(hdr->nlmsg_flags & NLM_F_REQUEST_) ||
            hdr->nlmsg_type >> 8 != NFNL_SUBSYS_NFTABLES_)
        return _EINVAL;
    return nft_change(change, &req);
}

// After which of `n` messages, all of them good, are there chains that do not end?
static const struct nlmsghdr_ *batch_culprit(const struct nf_ruleset *before, const void *data, size_t len, size_t start, int n) {
    int good = 0, bad = n;
    while (bad - good > 1 && !signal_fatal_pending()) {
        const int half = good + (bad - good) / 2;
        struct change change = {.rules = ruleset_copy(before)};
        if (change.rules == NULL)
            break;
        size_t off = start;
        for (int i = 0; i < half; i++)
            (void) batch_message(&change, next_message(data, len, &off));
        *(ruleset_weigh(change.rules) < 0 ? &bad : &good) = half;
        ruleset_free(change.rules);
        free(change.echo.data);
    }
    const struct nlmsghdr_ *hdr = NULL;
    for (int i = 0; i < bad; i++)
        hdr = next_message(data, len, &start);
    return hdr;
}

static int batch_run(struct fd *sock, struct net_namespace *ns, const void *data, size_t len, size_t *off, const struct nlmsghdr_ *begin) {
    struct request req;
    uint32_t wanted;
    if (!request_read(begin, &req))
        return 0;
    const uint16_t subsystem = ntohs(((const struct nfgenmsg_ *) (begin + 1))->res_id);
    struct net_nf *nf = nf_to_change(ns);
    int err = nf == NULL ? _ENOMEM : subsystem != NFNL_SUBSYS_NFTABLES_ ? _EOPNOTSUPP : 0;
    // It was made out from rules that have changed since: to be made out again.
    if (err == 0 && nf_be32(req.attrs, req.len, 1, &wanted) && wanted != 0 && wanted != nf->generation)
        err = _ERESTART;
    struct change change = {.rules = err == 0 ? ruleset_copy(nf->rules) : NULL, .generation = err == 0 ? nf->generation + 1 : 0};
    if (err == 0 && change.rules == NULL)
        err = _ENOMEM;
    if (err < 0) {
        if (nf != NULL)
            unlock(&nf->changing);
        *off = len;
        return netlink_append_error(sock, begin->nlmsg_seq, begin, err);
    }
    // What failed is told of, each one, and then nothing is changed.
    struct answer {
        const struct nlmsghdr_ *hdr;
        int err;
    } *answers = NULL;
    int n = 0, room = 0, messages = 0;
    bool failed = false, ended = false;
    const size_t start = *off;
    const struct nlmsghdr_ *hdr;
    while ((hdr = next_message(data, len, off)) != NULL) {
        if (hdr->nlmsg_type == NFNL_MSG_BATCH_END_) {
            ended = true;
            break;
        }
        // Who is to end does not go on with it, for it may be long.
        if (messages % 256 == 0 && signal_fatal_pending()) {
            ruleset_free(change.rules);
            unlock(&nf->changing);
            free(change.echo.data);
            free(answers);
            return _EINTR;
        }
        err = batch_message(&change, hdr);
        messages++;
        if (err == 0 && !(hdr->nlmsg_flags & NLM_F_ACK_))
            continue;
        failed |= err < 0;
        if (n == room) {
            struct answer *more = realloc(answers, (size_t) (room * 2 + 16) * sizeof(*answers));
            if (more == NULL) {
                failed = true;
                break;
            }
            answers = more;
            room = room * 2 + 16;
        }
        answers[n++] = (struct answer) {.hdr = hdr, .err = err};
    }
    // The chains are looked at as they will be, and what makes them endless is told of.
    const struct nlmsghdr_ *culprit = NULL;
    if (!failed && messages != 0 && ruleset_weigh(change.rules) < 0) {
        failed = true;
        culprit = batch_culprit(nf->rules, data, len, start, messages);
    }
    // (One without an end was to see whether it could be done: nft -c.)
    if (failed || !ended) {
        ruleset_free(change.rules);
    } else if (!ruleset_replace(nf, change.rules)) {
        failed = true;
        culprit = begin;
    }
    unlock(&nf->changing);
    const bool changed = !failed && ended;
    if (changed)
        net_fwd_changed(ns);
    err = 0;
    if (changed && change.echo.len != 0) {
        tell_generation(&change.echo, begin->nlmsg_seq, change.generation);
        err = out_send(sock, &change.echo);
    }
    free(change.echo.data);
    if (culprit != NULL)
        err = netlink_append_error(sock, culprit->nlmsg_seq, culprit, culprit == begin ? _ENOMEM : _EMLINK);
    for (int i = 0; err >= 0 && i < n; i++)
        if (answers[i].hdr != culprit)
            err = netlink_append_error(sock, answers[i].hdr->nlmsg_seq, answers[i].hdr, answers[i].err);
    free(answers);
    return err;
}

// NFT_COMPAT: is there an extension of iptables' of this name and number?
static int compat_get(const struct request *req, struct out *out) {
    char name[64];
    uint32_t revision, target;
    if (req->what != 0 || nf_string(req->attrs, req->len, 1, name, sizeof(name)) < 0 || !nf_be32(req->attrs, req->len, 2, &revision) ||
            !nf_be32(req->attrs, req->len, 3, &target))
        return _EINVAL;
    int best = -1;
    for (uint32_t r = 0; r < 8; r++)
        if (nf_xt_known(name, r, target != 0))
            best = (int) r;
    if (best < 0)
        return _ENOENT;
    if (!nf_xt_known(name, revision, target != 0))
        return _EPROTONOSUPPORT;
    const size_t at = message(out, NFNL_SUBSYS_NFT_COMPAT_ << 8, 0, req->hdr->nlmsg_seq, req->family, 0);
    put_text(out, 1, name);
    put32(out, 2, (uint32_t) best);
    put32(out, 3, target);
    message_end(out, at);
    return 0;
}

// Connections are not followed one by one, so there are none to tell of.
static int conntrack_ask(const struct request *req, bool dump) {
    switch (req->what) {
        case 1: case 3: case 4: case 5: case 6: case 7:
            return dump ? 0 : _ENOENT;
        case 2:
            return netlink_attr_find(req->attrs, req->len, 1) == NULL && netlink_attr_find(req->attrs, req->len, 2) == NULL ? 0 : _ENOENT;
        case 0:
            return _EOPNOTSUPP;
        default:
            return _EINVAL;
    }
}

int netlink_handle_netfilter(struct fd *sock, const void *data, size_t len) {
    struct net_namespace *ns = sock->socket.net_ns;
    size_t off = 0;
    const struct nlmsghdr_ *hdr = next_message(data, len, &off);
    if (hdr == NULL)
        return 0;
    if (!netlink_ns_capable(net_ns_owner(ns), CAP_NET_ADMIN_))
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EPERM);
    int err = 0;
    for (; hdr != NULL && err >= 0; hdr = next_message(data, len, &off)) {
        if (hdr->nlmsg_type == NFNL_MSG_BATCH_BEGIN_) {
            err = batch_run(sock, ns, data, len, &off, hdr);
            continue;
        }
        struct request req;
        // What is not a request, or says nothing, is passed over.
        if (!(hdr->nlmsg_flags & NLM_F_REQUEST_) || hdr->nlmsg_type < 0x10 || !request_read(hdr, &req))
            continue;
        const bool dump = (hdr->nlmsg_flags & NLM_F_DUMP_) == NLM_F_DUMP_;
        struct out out = {0};
        int said = _EINVAL;
        switch (hdr->nlmsg_type >> 8) {
            case NFNL_SUBSYS_NFTABLES_: {
                struct net_nf *nf = nf_to_change(ns);
                said = nf != NULL ? nft_get(nf, &req, dump, &out) : _ENOMEM;
                if (nf != NULL)
                    unlock(&nf->changing);
                break;
            }
            case NFNL_SUBSYS_NFT_COMPAT_:
                said = compat_get(&req, &out);
                break;
            case NFNL_SUBSYS_CTNETLINK_:
            case NFNL_SUBSYS_CTNETLINK_EXP_:
                said = conntrack_ask(&req, dump);
                break;
        }
        if (said < 0)
            free(out.data);
        else
            err = out_send(sock, &out);
        if (err < 0)
            break;
        if (said >= 0 && dump)
            err = netlink_append_done(sock, hdr->nlmsg_seq);
        else if (said < 0 || (hdr->nlmsg_flags & NLM_F_ACK_))
            err = netlink_append_error(sock, hdr->nlmsg_seq, hdr, said);
    }
    return err < 0 ? err : 0;
}

// ---- for fs/net_fwd.c

bool net_nf_any(struct net_namespace *ns, enum net_nf_hook hook) {
    const struct net_nf *nf = ns != NULL ? atomic_load(&ns->nf) : &main_nf;
    const unsigned hooks = nf != NULL ? atomic_load(&nf->hooks) : 0;
    return hook == NET_NF_HOOKS ? hooks != 0 : (hooks & 1u << hook) != 0;
}

enum net_nf_verdict net_nf_ask(struct net_namespace *ns, enum net_nf_hook hook, struct net_nf_flow *flow) {
    if (!net_nf_any(ns, hook))
        return NET_NF_ACCEPT;
    lock(&nf_lock, 0);
    const struct net_nf *nf = nf_of_locked(ns, false);
    const enum net_nf_verdict said = nf != NULL && nf->rules != NULL ? nf_ruleset_ask(nf->rules, hook, flow) : NET_NF_ACCEPT;
    unlock(&nf_lock);
    if (flow->work > NF_WORK_MAX) {
        // (A minute goes by before it is said again.)
        static _Atomic uint64_t said_at;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        const uint64_t at = (uint64_t) now.tv_sec + 60;
        uint64_t last = atomic_load(&said_at);
        if ((last == 0 || at - last >= 60) && atomic_compare_exchange_strong(&said_at, &last, at))
            printk("nf_tables: a connection was dropped, for it takes more than %u steps through the rules\n", NF_WORK_MAX);
    }
    return said;
}

int net_nf_ports(struct net_namespace *ns, uint16_t *ports, int max) {
    lock(&nf_lock, 0);
    const struct net_nf *nf = nf_of_locked(ns, false);
    const int n = nf != NULL && nf->rules != NULL ? nf_ruleset_ports(nf->rules, ports, max) : 0;
    unlock(&nf_lock);
    return n;
}

void net_nf_namespace_gone(struct net_namespace *ns) {
    struct net_nf *nf = atomic_exchange(&ns->nf, NULL);
    if (nf != NULL)
        ruleset_free(nf->rules);
    free(nf);
}

// ---- a saved session's: the messages that would make them again

static void nf_ckpt_tell(struct out *out, struct net_nf *nf) {
    const uint16_t flags = NLM_F_REQUEST_ | NLM_F_CREATE_NF_ | NLM_F_APPEND_NF_;
    lock(&nf->changing, 0);
    const struct nf_ruleset *rules = nf->rules;
    for (int t = 0; rules != NULL && t < rules->n_tables; t++) {
        const struct nf_table *table = rules->tables[t];
        tell_table(out, table, flags, 0, 0);
        for (int c = 0; c < table->n_chains; c++)
            tell_chain(out, table, table->chains[c], flags, 0, 0);
        for (int o = 0; o < table->n_objects; o++)
            tell_object(out, table, table->objects[o], flags, 0, 0);
        for (int s = 0; s < table->n_sets; s++) {
            tell_set(out, table, table->sets[s], flags, 0, 0);
            tell_elems(out, table, table->sets[s], flags, 0, 0);
        }
        for (int c = 0; c < table->n_chains; c++)
            for (int r = 0; r < table->chains[c]->n_rules; r++) {
                // (Each after the one before it, which is where the last one is.)
                tell_rule(out, table, table->chains[c], r, flags, 0, 0);
            }
    }
    unlock(&nf->changing);
}

// One network's rules: whose, and how many bytes of messages follow.
struct nf_ckpt_head {
    uint64_t ns, size;
};

int net_nf_ckpt_save(struct net_namespace *const *nss, unsigned n, char **data, size_t *size) {
    struct ckpt_blob blob = {0};
    bool failed = false;
    for (unsigned i = 0; i <= n && !failed; i++) {
        struct net_namespace *ns = i < n ? nss[i] : NULL;
        struct net_nf *nf = ns != NULL ? atomic_load(&ns->nf) : &main_nf;
        if (nf == NULL)
            continue;
        struct out out = {0};
        nf_ckpt_tell(&out, nf);
        const struct nf_ckpt_head head = {ns != NULL ? ns->inode : 0, out.len};
        if (out.len != 0) {
            ckpt_blob_put(&blob, &head, sizeof(head));
            ckpt_blob_put(&blob, out.data, out.len);
        }
        failed = out.failed;
        free(out.data);
    }
    if (failed || blob.failed) {
        free(blob.buf);
        return _ENOMEM;
    }
    *data = blob.buf;
    *size = blob.len;
    return 0;
}

// What cannot be put back is left out and told of: the session is worth more.
static int nf_ckpt_make(struct net_namespace *ns, const char *data, size_t size) {
    struct change change = {.rules = calloc(1, sizeof(*change.rules)), .restoring = true};
    if (change.rules == NULL)
        return _ENOMEM;
    size_t off = 0;
    int left_out = 0, first = 0;
    const struct nlmsghdr_ *hdr;
    while ((hdr = next_message(data, size, &off)) != NULL) {
        struct request req;
        const int err = request_read(hdr, &req) ? nft_change(&change, &req) : _EINVAL;
        if (err < 0 && left_out++ == 0)
            first = err;
    }
    if (left_out != 0 || off < size)
        printk("restore: %d of the packet filter's rules and sets could not be put back (error %d)\n", left_out + (off < size), first);
    struct net_nf *nf = nf_to_change(ns);
    if (nf == NULL) {
        ruleset_free(change.rules);
        return _ENOMEM;
    }
    const bool ok = ruleset_replace(nf, change.rules);
    unlock(&nf->changing);
    net_fwd_changed(ns);
    return ok ? 0 : _ENOMEM;
}

int net_nf_ckpt_restore(const char *data, size_t size) {
    int err = 0;
    bool machines = false;
    size_t at = 0;
    while (err == 0 && size - at >= sizeof(struct nf_ckpt_head)) {
        struct nf_ckpt_head head;
        struct net_namespace *ns;
        memcpy(&head, data + at, sizeof(head));
        at += sizeof(head);
        if (head.size > size - at || !ckpt_ns_net(head.ns, &ns))
            return _EINVAL;
        // (As the messages were written: at the start of a buffer of their own.)
        char *messages = malloc((size_t) head.size + 1);
        if (messages == NULL)
            return _ENOMEM;
        memcpy(messages, data + at, (size_t) head.size);
        at += (size_t) head.size;
        err = nf_ckpt_make(ns, messages, (size_t) head.size);
        free(messages);
        machines |= ns == NULL;
    }
    // (Nothing: the machine's own are none.)
    return err == 0 && !machines ? nf_ckpt_make(NULL, NULL, 0) : err;
}
