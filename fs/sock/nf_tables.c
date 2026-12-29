#include "fs/sock/sock_internal.h"
#include "fs/sock/nf_tables.h"
#include "fs/net_fwd.h"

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
};

static lock_t nf_lock = LOCK_INITIALIZER;
static struct net_nf main_nf = {.generation = 1};

// With the lock held.
static struct net_nf *nf_of_locked(struct net_namespace *ns, bool make) {
    if (ns == NULL)
        return &main_nf;
    struct net_nf *nf = atomic_load(&ns->nf);
    if (nf == NULL && make && (nf = calloc(1, sizeof(*nf))) != NULL) {
        nf->generation = 1;
        atomic_store(&ns->nf, nf);
    }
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
    free(chain->rules);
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
    free(table->userdata);
    free(table);
}

static void ruleset_free(struct nf_ruleset *set) {
    if (set == NULL)
        return;
    for (int i = 0; i < set->n_tables; i++)
        table_free(set->tables[i]);
    free(set->tables);
    free(set);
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
        table->userdata = blob_copy(old->userdata);
        if (!LIST_ADD(to->tables, to->n_tables, to->room, table)) {
            table_free(table);
            break;
        }
        for (int c = 0; ok && c < old->n_chains; c++) {
            const struct nf_chain *was = old->chains[c];
            struct nf_chain *chain = calloc(1, sizeof(*chain));
            if (chain == NULL || !LIST_ADD(table->chains, table->n_chains, table->room_chains, chain)) {
                free(chain);
                ok = false;
                break;
            }
            memcpy(chain->name, was->name, sizeof(chain->name));
            memcpy(chain->type, was->type, sizeof(chain->type));
            chain->handle = was->handle, chain->flags = was->flags, chain->base = was->base, chain->hook = was->hook;
            chain->priority = was->priority, chain->policy = was->policy, chain->counted = was->counted;
            atomic_store(&chain->packets, atomic_load(&was->packets));
            atomic_store(&chain->bytes, atomic_load(&was->bytes));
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
            if (set == NULL || !LIST_ADD(table->sets, table->n_sets, table->room_sets, set)) {
                free(set);
                ok = false;
                break;
            }
            *set = *was;
            set->id = 0;
            set->elems = NULL;
            set->n_elems = set->room = 0;
            set->userdata = blob_copy(was->userdata);
            set->desc = blob_copy(was->desc);
            for (int e = 0; ok && e < was->n_elems; e++) {
                ok = LIST_ADD(set->elems, set->n_elems, set->room, was->elems[e]);
                if (ok)
                    atomic_fetch_add(&was->elems[e]->refs, 1);
            }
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
    for (int i = 0; i < table->n_chains; i++)
        if (strcmp(table->chains[i]->name, name) == 0)
            return table->chains[i];
    return NULL;
}

struct nf_set *nf_set_find(const struct nf_table *table, const char *name) {
    for (int i = 0; i < table->n_sets; i++)
        if (strcmp(table->sets[i]->name, name) == 0)
            return table->sets[i];
    return NULL;
}

static int at_chain(const struct nf_table *table, const struct nf_chain *chain) {
    for (int i = 0; i < table->n_chains; i++)
        if (table->chains[i] == chain)
            return i;
    return -1;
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
            (code & 0xff) != NF_ACCEPT_ && (code & 0xff) != NF_DROP_ && (code & 0xff) != 3 /* NF_QUEUE */) {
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

static uint32_t chain_use(const struct nf_table *table, const struct nf_chain *chain) {
    uint32_t use = (uint32_t) chain->n_rules;
    for (int c = 0; c < table->n_chains; c++)
        for (int r = 0; r < table->chains[c]->n_rules; r++) {
            const struct nf_rule *rule = table->chains[c]->rules[r];
            for (int e = 0; e < rule->n_exprs; e++)
                use += rule->exprs[e].verdict != NULL && strcmp(rule->exprs[e].verdict->chain, chain->name) == 0;
        }
    for (int s = 0; s < table->n_sets; s++)
        for (int e = 0; e < table->sets[s]->n_elems; e++)
            use += table->sets[s]->elems[e]->verdict != NULL && strcmp(table->sets[s]->elems[e]->verdict->chain, chain->name) == 0;
    return use;
}

static uint32_t set_use(const struct nf_table *table, const struct nf_set *set) {
    uint32_t use = 0;
    for (int c = 0; c < table->n_chains; c++)
        for (int r = 0; r < table->chains[c]->n_rules; r++) {
            const struct nf_rule *rule = table->chains[c]->rules[r];
            for (int e = 0; e < rule->n_exprs; e++)
                use += nf_expr_is(&rule->exprs[e], "lookup") && strcmp(rule->exprs[e].name, set->name) == 0;
        }
    return use;
}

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
    put32(out, 6, chain_use(table, chain));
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
                const struct nf_elem *found = key_len == set->key_len ? nf_set_lookup(set, key) : NULL;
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
            if (chain_use(table, chain) != (uint32_t) chain->n_rules)
                return _EBUSY;
            memcpy(chain->name, name, sizeof(name));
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
        if (err == 0 && !LIST_ADD(table->chains, table->n_chains, table->room_chains, chain))
            err = _ENOMEM;
        if (err < 0) {
            chain_free(chain);
            return err;
        }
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
        for (bool more = true; more;) {
            more = false;
            for (int c = table->n_chains - 1; c >= 0; c--) {
                struct nf_chain *chain = table->chains[c];
                if (chain_use(table, chain) != (uint32_t) chain->n_rules)
                    continue;
                list_cut(table->chains, &table->n_chains, c);
                chain_free(chain);
                more = true;
            }
        }
        return 0;
    }
    for (int c = 0; c < table->n_chains; c++) {
        struct nf_chain *chain = table->chains[c];
        if (numbered ? chain->handle != handle : strcmp(chain->name, name) != 0)
            continue;
        if (((req->hdr->nlmsg_flags & NLM_F_NONREC_NF_) && chain->n_rules != 0) ||
                chain_use(table, chain) != (uint32_t) chain->n_rules)
            return _EBUSY;
        list_cut(table->chains, &table->n_chains, c);
        chain_free(chain);
        return 0;
    }
    return _ENOENT;
}

// Can `from` come to `to`, by its rules' jumps and its maps'?
static bool chain_reaches(const struct nf_table *table, const struct nf_chain *from, const struct nf_chain *to, int depth) {
    if (from == to)
        return true;
    if (depth > 16)
        return true;
    for (int r = 0; r < from->n_rules; r++) {
        const struct nf_rule *rule = from->rules[r];
        for (int e = 0; e < rule->n_exprs; e++) {
            const struct nf_expr *expr = &rule->exprs[e];
            const struct nf_chain *next = expr->verdict != NULL && expr->verdict->chain[0] != '\0' ? nf_chain_find(table, expr->verdict->chain) : NULL;
            if (next != NULL && chain_reaches(table, next, to, depth + 1))
                return true;
            const struct nf_set *set = expr->has_dreg && nf_expr_is(expr, "lookup") ? nf_set_find(table, expr->name) : NULL;
            for (int i = 0; set != NULL && i < set->n_elems; i++) {
                const struct nf_verdict *verdict = set->elems[i]->verdict;
                next = verdict != NULL && verdict->chain[0] != '\0' ? nf_chain_find(table, verdict->chain) : NULL;
                if (next != NULL && chain_reaches(table, next, to, depth + 1))
                    return true;
            }
        }
    }
    return false;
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
            else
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

static int rule_at(const struct nf_chain *chain, uint64_t handle) {
    for (int r = 0; r < chain->n_rules; r++)
        if (chain->rules[r]->handle == handle)
            return r;
    return -1;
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
    for (int e = 0; e < rule->n_exprs; e++) {
        const struct nf_verdict *verdict = rule->exprs[e].verdict;
        const struct nf_chain *to = verdict != NULL && verdict->chain[0] != '\0' ? nf_chain_find(table, verdict->chain) : NULL;
        if (to != NULL && chain_reaches(table, to, chain, 0)) {
            rule_release(rule);
            return _ELOOP;
        }
    }
    rule->handle = handle_next(change, req, 3, &table->last_handle);
    if (at >= 0) {
        rule_release(chain->rules[at]);
        chain->rules[at] = rule;
    } else {
        if (!room_for(&chain->rules, chain->n_rules, &chain->room)) {
            rule_release(rule);
            return _ENOMEM;
        }
        if (flags & NLM_F_APPEND_NF_)
            at = position >= 0 ? position + 1 : chain->n_rules;
        else
            at = position >= 0 ? position : 0;
        memmove(chain->rules + at + 1, chain->rules + at, (size_t) (chain->n_rules - at) * sizeof(chain->rules[0]));
        chain->rules[at] = rule;
        chain->n_rules++;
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
        rule_release(chain->rules[at]);
        list_cut(chain->rules, &chain->n_rules, at);
        return 0;
    }
    // Every one of the chain, or of the table.
    for (int c = 0; c < table->n_chains; c++) {
        if (chain != NULL && table->chains[c] != chain)
            continue;
        for (int r = 0; r < table->chains[c]->n_rules; r++)
            rule_release(table->chains[c]->rules[r]);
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
        // The first number that makes a name there is not.
        char made[NFT_NAME_MAX + 16];
        for (int i = 0;; i++) {
            snprintf(made, sizeof(made), "%.*s%d%s", (int) (number - name), name, i, number + 2);
            if (nf_set_find(table, made) == NULL)
                break;
        }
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
    if (!LIST_ADD(table->sets, table->n_sets, table->room_sets, set)) {
        set_free(set);
        return _ENOMEM;
    }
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
        if (set_use(table, set) != 0)
            return _EBUSY;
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
    if (!(elem->flags & NFT_SET_ELEM_CATCHALL_)) {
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

static int elem_at(const struct nf_set *set, const struct nf_elem *elem) {
    for (int e = 0; e < set->n_elems; e++) {
        const struct nf_elem *each = set->elems[e];
        if (each->flags == elem->flags && memcmp(each->key, elem->key, sizeof(elem->key)) == 0 &&
                each->has_end == elem->has_end && memcmp(each->key_end, elem->key_end, sizeof(elem->key_end)) == 0)
            return e;
    }
    return -1;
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
            elem_release(set->elems[e]);
        set->n_elems = 0;
        return 0;
    }
    size_t n;
    const uint8_t *in = inside(list, &n);
    for (size_t off = 0; off + sizeof(struct nlattr_) <= n;) {
        const struct nlattr_ *attr = (const struct nlattr_ *) (in + off);
        if (attr->nla_len < sizeof(*attr) || attr->nla_len > n - off)
            return _EINVAL;
        struct nf_elem *elem;
        if ((err = elem_parse(table, set, attr, add, &elem)) < 0)
            return err;
        const int at = elem_at(set, elem);
        if (add && at < 0) {
            if (!LIST_ADD(set->elems, set->n_elems, set->room, elem)) {
                elem_release(elem);
                return _ENOMEM;
            }
        } else {
            if (add) {
                const struct nf_elem *was = set->elems[at];
                const bool same = memcmp(was->data, elem->data, sizeof(was->data)) == 0 && (was->verdict == NULL) == (elem->verdict == NULL) &&
                    (was->verdict == NULL || (was->verdict->code == elem->verdict->code && strcmp(was->verdict->chain, elem->verdict->chain) == 0));
                err = (req->hdr->nlmsg_flags & NLM_F_EXCL_NF_) ? _EEXIST : same ? 0 : _EBUSY;
            } else if (at >= 0) {
                elem_release(set->elems[at]);
                list_cut(set->elems, &set->n_elems, at);
            } else if (!may_be_gone) {
                err = _ENOENT;
            }
            elem_release(elem);
            if (err < 0)
                return err;
        }
        off += NLA_ALIGN(attr->nla_len);
    }
    return 0;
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

// What had no name but in a rule goes with the last one that had it. The numbers of
// the batch are over.
static void ruleset_settle(struct nf_ruleset *rules) {
    for (int t = 0; t < rules->n_tables; t++) {
        struct nf_table *table = rules->tables[t];
        for (bool more = true; more;) {
            more = false;
            for (int s = table->n_sets - 1; s >= 0; s--) {
                struct nf_set *set = table->sets[s];
                if (!(set->flags & NFT_SET_ANONYMOUS_) || set_use(table, set) != 0)
                    continue;
                list_cut(table->sets, &table->n_sets, s);
                set_free(set);
                more = true;
            }
            for (int c = table->n_chains - 1; c >= 0; c--) {
                struct nf_chain *chain = table->chains[c];
                if (!(chain->flags & 4) || chain_use(table, chain) != (uint32_t) chain->n_rules)
                    continue;
                list_cut(table->chains, &table->n_chains, at_chain(table, chain));
                chain_free(chain);
                more = true;
            }
        }
        for (int s = 0; s < table->n_sets; s++)
            table->sets[s]->id = 0;
        for (int c = 0; c < table->n_chains; c++) {
            table->chains[c]->id = 0;
            for (int r = 0; r < table->chains[c]->n_rules; r++)
                table->chains[c]->rules[r]->id = 0;
        }
    }
}

static unsigned ruleset_hooks(const struct nf_ruleset *rules) {
    unsigned hooks = 0;
    for (int t = 0; t < rules->n_tables; t++) {
        const uint8_t f = rules->tables[t]->family;
        for (int c = 0; (f == NFPROTO_INET_ || f == NFPROTO_IPV4_ || f == NFPROTO_IPV6_) && c < rules->tables[t]->n_chains; c++)
            if (rules->tables[t]->chains[c]->base)
                hooks |= 1u << rules->tables[t]->chains[c]->hook;
    }
    return hooks;
}

static void ruleset_replace_locked(struct net_nf *nf, struct nf_ruleset *rules) {
    ruleset_settle(rules);
    ruleset_free(nf->rules);
    nf->rules = rules;
    nf->generation++;
    if (nf->generation == 0)
        nf->generation = 1;
    atomic_store(&nf->hooks, ruleset_hooks(rules));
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

static int batch_run(struct fd *sock, struct net_namespace *ns, const void *data, size_t len, size_t *off, const struct nlmsghdr_ *begin) {
    struct request req;
    uint32_t wanted;
    if (!request_read(begin, &req))
        return 0;
    const uint16_t subsystem = ntohs(((const struct nfgenmsg_ *) (begin + 1))->res_id);
    lock(&nf_lock, 0);
    struct net_nf *nf = nf_of_locked(ns, true);
    int err = nf == NULL ? _ENOMEM : subsystem != NFNL_SUBSYS_NFTABLES_ ? _EOPNOTSUPP : 0;
    // It was made out from rules that have changed since: to be made out again.
    if (err == 0 && nf_be32(req.attrs, req.len, 1, &wanted) && wanted != 0 && wanted != nf->generation)
        err = _ERESTART;
    struct change change = {.rules = err == 0 ? ruleset_copy(nf->rules) : NULL, .generation = err == 0 ? nf->generation + 1 : 0};
    if (err == 0 && change.rules == NULL)
        err = _ENOMEM;
    if (err < 0) {
        unlock(&nf_lock);
        *off = len;
        return netlink_append_error(sock, begin->nlmsg_seq, begin, err);
    }
    // What failed is told of, each one, and then nothing is changed.
    struct answer {
        const struct nlmsghdr_ *hdr;
        int err;
    } *answers = NULL;
    int n = 0, room = 0;
    bool failed = false, ended = false;
    const struct nlmsghdr_ *hdr;
    while ((hdr = next_message(data, len, off)) != NULL) {
        if (hdr->nlmsg_type == NFNL_MSG_BATCH_END_) {
            ended = true;
            break;
        }
        if (hdr->nlmsg_type == NFNL_MSG_BATCH_BEGIN_)
            err = _EINVAL;
        else if (!request_read(hdr, &req) || !(hdr->nlmsg_flags & NLM_F_REQUEST_) || hdr->nlmsg_type >> 8 != NFNL_SUBSYS_NFTABLES_)
            err = _EINVAL;
        else
            err = nft_change(&change, &req);
        if (err == 0 && !(hdr->nlmsg_flags & NLM_F_ACK_))
            continue;
        failed |= err < 0;
        if (n == room) {
            struct answer *more = realloc(answers, (size_t) (room + 16) * sizeof(*answers));
            if (more == NULL) {
                failed = true;
                break;
            }
            answers = more;
            room += 16;
        }
        answers[n++] = (struct answer) {.hdr = hdr, .err = err};
    }
    // (One without an end was to see whether it could be done: nft -c.)
    if (failed || !ended)
        ruleset_free(change.rules);
    else
        ruleset_replace_locked(nf, change.rules);
    unlock(&nf_lock);
    const bool changed = !failed && ended;
    if (changed)
        net_fwd_changed(ns);
    err = 0;
    if (changed && change.echo.len != 0) {
        tell_generation(&change.echo, begin->nlmsg_seq, change.generation);
        err = out_send(sock, &change.echo);
    }
    free(change.echo.data);
    for (int i = 0; err >= 0 && i < n; i++)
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
                lock(&nf_lock, 0);
                const struct net_nf *nf = nf_of_locked(ns, true);
                said = nf != NULL ? nft_get(nf, &req, dump, &out) : _ENOMEM;
                unlock(&nf_lock);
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

int net_nf_ckpt_save(char **data, size_t *size) {
    struct out out = {0};
    const uint16_t flags = NLM_F_REQUEST_ | NLM_F_CREATE_NF_ | NLM_F_APPEND_NF_;
    lock(&nf_lock, 0);
    const struct nf_ruleset *rules = main_nf.rules;
    for (int t = 0; rules != NULL && t < rules->n_tables; t++) {
        const struct nf_table *table = rules->tables[t];
        tell_table(&out, table, flags, 0, 0);
        for (int c = 0; c < table->n_chains; c++)
            tell_chain(&out, table, table->chains[c], flags, 0, 0);
        for (int o = 0; o < table->n_objects; o++)
            tell_object(&out, table, table->objects[o], flags, 0, 0);
        for (int s = 0; s < table->n_sets; s++) {
            tell_set(&out, table, table->sets[s], flags, 0, 0);
            tell_elems(&out, table, table->sets[s], flags, 0, 0);
        }
        for (int c = 0; c < table->n_chains; c++)
            for (int r = 0; r < table->chains[c]->n_rules; r++) {
                // (Each after the one before it, which is where the last one is.)
                tell_rule(&out, table, table->chains[c], r, flags, 0, 0);
            }
    }
    unlock(&nf_lock);
    if (out.failed) {
        free(out.data);
        return _ENOMEM;
    }
    *data = (char *) out.data;
    *size = out.len;
    return 0;
}

int net_nf_ckpt_restore(const char *data, size_t size) {
    struct change change = {.rules = calloc(1, sizeof(*change.rules)), .restoring = true};
    if (change.rules == NULL)
        return _ENOMEM;
    size_t off = 0;
    int err = 0;
    const struct nlmsghdr_ *hdr;
    while (err == 0 && (hdr = next_message(data, size, &off)) != NULL) {
        struct request req;
        err = request_read(hdr, &req) ? nft_change(&change, &req) : _EINVAL;
    }
    if (err < 0) {
        ruleset_free(change.rules);
        return err;
    }
    lock(&nf_lock, 0);
    ruleset_replace_locked(&main_nf, change.rules);
    unlock(&nf_lock);
    net_fwd_changed(NULL);
    return 0;
}
