#include "fs/sock/sock_internal.h"
#include "fs/sock/nf_tables.h"

// ---- What a rule says: see fs/net_nf.h --------------------------------------
//
// nft's rules are little programs. Each expression reads or writes registers, a
// comparison that fails ends the rule, and one of them may end the chain. Here is
// what each of them is, read once as the rule is added, and carried out on a
// connection's first packet, whose headers are made up from what is known of it.
//
// iptables-nft keeps the extensions of the old iptables in its rules as they were
// ("match" and "target"), each with a structure of its own.

enum nf_op {
    OP_BITWISE, OP_BYTEORDER, OP_CMP, OP_COUNTER, OP_CT, OP_FIB, OP_IMMEDIATE, OP_LIMIT, OP_LOOKUP, OP_MASQ,
    OP_MATCH, OP_META, OP_NAT, OP_NOTHING, OP_PAYLOAD, OP_RANGE, OP_REDIR, OP_REJECT, OP_TARGET,
};

struct nf_expr_kind {
    const char *name;
    enum nf_op op;
};

static const struct nf_expr_kind expr_kinds[] = {
    {"bitwise", OP_BITWISE},
    {"byteorder", OP_BYTEORDER},
    {"cmp", OP_CMP},
    {"connlimit", OP_LIMIT},
    {"counter", OP_COUNTER},
    {"ct", OP_CT},
    {"fib", OP_FIB},
    {"immediate", OP_IMMEDIATE},
    {"limit", OP_LIMIT},
    {"log", OP_NOTHING},
    {"lookup", OP_LOOKUP},
    {"masq", OP_MASQ},
    {"match", OP_MATCH},
    {"meta", OP_META},
    {"nat", OP_NAT},
    {"notrack", OP_NOTHING},
    {"objref", OP_NOTHING},
    {"payload", OP_PAYLOAD},
    {"quota", OP_LIMIT},
    {"range", OP_RANGE},
    {"redir", OP_REDIR},
    {"reject", OP_REJECT},
    {"target", OP_TARGET},
};

const char *nf_expr_name(const struct nf_expr *expr) {
    return expr->kind->name;
}

bool nf_expr_is(const struct nf_expr *expr, const char *name) {
    return strcmp(expr->kind->name, name) == 0;
}

void nf_expr_free(struct nf_expr *expr) {
    free(expr->raw);
    free(expr->info);
    free(expr->verdict);
}

// Four registers of 16 bytes, by their old numbers, or sixteen of 4.
static bool reg_parse(const void *attrs, size_t len, uint16_t type, uint8_t *out, bool *has) {
    uint32_t reg;
    *has = nf_be32(attrs, len, type, &reg);
    if (!*has)
        return true;
    if (reg <= 4)
        *out = (uint8_t) (reg * 4);
    else if (reg >= 8 && reg < 24)
        *out = (uint8_t) (reg - 4);
    else
        return false;
    return true;
}

// Can so many bytes be there? None is not a number of them.
static int reg_check(uint8_t reg, uint32_t len) {
    if (reg < 4 || len == 0)
        return _EINVAL;
    return len <= NFT_DATA_MAX && reg * 4u + len <= NFT_REGS * 4 ? 0 : _ERANGE;
}

static bool reg_holds(uint8_t reg, uint32_t len) {
    return reg_check(reg, len) == 0;
}

int nf_lookup_fits(const struct nf_expr *expr, const struct nf_set *set) {
    const int err = reg_check(expr->sreg, set->key_len);
    if (err < 0 || !expr->has_dreg)
        return err;
    if (set->data_type == NFT_DATA_VERDICT_)
        return expr->dreg == 0 ? 0 : _EINVAL;
    return reg_check(expr->dreg, set->data_len);
}

// ---- iptables' extensions

struct xt_kind {
    const char *name;
    bool target;
    uint32_t revisions;     // a bit for each
    size_t size;            // that is read of it, at the least (xt_size)
};
static const struct xt_kind xt_kinds[] = {
    {"addrtype", false, 3, 8},
    {"comment", false, 1, 0},
    {"conntrack", false, 14, 152},
    {"icmp", false, 1, 4},
    {"icmp6", false, 1, 4},
    {"iprange", false, 2, 65},
    {"limit", false, 1, 0},
    {"mark", false, 2, 9},
    {"multiport", false, 2, 48},
    {"owner", false, 2, 18},
    {"state", false, 1, 4},
    {"tcp", false, 1, 12},
    {"udp", false, 1, 9},
    {"CHECKSUM", true, 1, 0},
    {"CONNMARK", true, 6, 0},
    {"CT", true, 7, 0},
    {"DNAT", true, 7, 20},
    {"LOG", true, 1, 0},
    {"MARK", true, 4, 8},
    {"MASQUERADE", true, 1, 20},
    {"NOTRACK", true, 1, 0},
    {"REDIRECT", true, 1, 20},
    {"REJECT", true, 1, 0},
    {"SNAT", true, 7, 20},
    {"TCPMSS", true, 1, 0},
};

static const struct xt_kind *xt_find(const char *name, bool target) {
    for (size_t i = 0; i < sizeof(xt_kinds) / sizeof(xt_kinds[0]); i++)
        if (xt_kinds[i].target == target && strcmp(xt_kinds[i].name, name) == 0)
            return &xt_kinds[i];
    return NULL;
}

// (A later one may have more to it.)
static size_t xt_size(const struct xt_kind *kind, uint32_t revision) {
    if (strcmp(kind->name, "conntrack") == 0)
        return revision == 1 ? 152 : revision == 2 ? 154 : 162;
    if (strcmp(kind->name, "addrtype") == 0)
        return revision == 0 ? 12 : 8;
    return kind->size;
}

bool nf_xt_known(const char *name, uint32_t revision, bool target) {
    const struct xt_kind *kind = xt_find(name, target);
    return kind != NULL && revision < 32 && (kind->revisions & 1u << revision) != 0;
}

// ---- reading one

int nf_expr_parse(struct nf_expr *expr, const char *name, const struct nlattr_ *data) {
    memset(expr, 0, sizeof(*expr));
    for (size_t i = 0; i < sizeof(expr_kinds) / sizeof(expr_kinds[0]); i++)
        if (strcmp(expr_kinds[i].name, name) == 0)
            expr->kind = &expr_kinds[i];
    if (expr->kind == NULL)
        return _ENOENT;
    const void *a = data != NULL ? data + 1 : NULL;
    const size_t n = data != NULL ? data->nla_len - sizeof(*data) : 0;
    if (data != NULL && (expr->raw = nf_blob_of(data)) == NULL)
        return _ENOMEM;
    uint32_t value;
    int err;
    bool ok = true;
    switch (expr->kind->op) {
        case OP_IMMEDIATE:
            ok = reg_parse(a, n, 1, &expr->dreg, &expr->has_dreg) && expr->has_dreg;
            if (ok && expr->dreg == 0) {
                const struct nlattr_ *of = netlink_attr_find(a, n, 2);
                return of == NULL ? _EINVAL : nf_verdict_parse(of, &expr->verdict, &expr->key);
            }
            if (ok && (err = nf_value(a, n, 2, expr->data, &expr->len)) < 0)
                return err;
            ok = ok && reg_holds(expr->dreg, expr->len);
            break;
        case OP_CMP:
            ok = reg_parse(a, n, 1, &expr->sreg, &expr->has_sreg) && expr->has_sreg && nf_be32(a, n, 2, &expr->op) && expr->op <= 5;
            if (ok && (err = nf_value(a, n, 3, expr->data, &expr->len)) < 0)
                return err;
            ok = ok && reg_holds(expr->sreg, expr->len);
            break;
        case OP_RANGE:
            ok = reg_parse(a, n, 1, &expr->sreg, &expr->has_sreg) && expr->has_sreg && nf_be32(a, n, 2, &expr->op) && expr->op <= 1;
            if (ok && ((err = nf_value(a, n, 3, expr->data, &expr->len)) < 0 || (err = nf_value(a, n, 4, expr->more, &value)) < 0))
                return err;
            ok = ok && value == expr->len && reg_holds(expr->sreg, expr->len);
            break;
        case OP_PAYLOAD:
            ok = nf_be32(a, n, 2, &expr->key) && nf_be32(a, n, 3, &expr->offset) && nf_be32(a, n, 4, &expr->len) &&
                reg_parse(a, n, 1, &expr->dreg, &expr->has_dreg) && reg_parse(a, n, 5, &expr->sreg, &expr->has_sreg) &&
                expr->has_dreg != expr->has_sreg;
            if (ok && (err = reg_check(expr->has_dreg ? expr->dreg : expr->sreg, expr->len)) < 0)
                return err;
            break;
        case OP_BITWISE:
            expr->op = 0;
            (void) nf_be32(a, n, 6, &expr->op);
            ok = reg_parse(a, n, 1, &expr->sreg, &expr->has_sreg) && expr->has_sreg && reg_parse(a, n, 2, &expr->dreg, &expr->has_dreg) &&
                expr->has_dreg && nf_be32(a, n, 3, &expr->len) && reg_holds(expr->sreg, expr->len) && reg_holds(expr->dreg, expr->len) &&
                reg_parse(a, n, 8, &expr->sreg2, &expr->has_sreg2) && expr->op <= 5 &&
                (!expr->has_sreg2 || (expr->op >= 3 && reg_holds(expr->sreg2, expr->len)));
            if (!ok)
                break;
            if (expr->op == 0) {
                uint32_t more = 0;
                if ((err = nf_value(a, n, 4, expr->data, &value)) < 0 || (err = nf_value(a, n, 5, expr->more, &more)) < 0)
                    return err;
                ok = value == expr->len && more == expr->len;
            } else if (!expr->has_sreg2) {
                if ((err = nf_value(a, n, 7, expr->data, &value)) < 0)
                    return err;
                // (By how many bits, or what with.)
                uint32_t shift;
                memcpy(&shift, expr->data, 4);
                ok = expr->op <= 2 ? value == 4 && shift < 32 : value == expr->len;
            }
            break;
        case OP_BYTEORDER:
            ok = reg_parse(a, n, 1, &expr->sreg, &expr->has_sreg) && expr->has_sreg && reg_parse(a, n, 2, &expr->dreg, &expr->has_dreg) &&
                expr->has_dreg && nf_be32(a, n, 3, &expr->op) && nf_be32(a, n, 4, &expr->len) && nf_be32(a, n, 5, &expr->offset) &&
                (expr->offset == 2 || expr->offset == 4 || expr->offset == 8) && reg_holds(expr->sreg, expr->len) && reg_holds(expr->dreg, expr->len);
            break;
        case OP_META:
        case OP_CT:
            ok = nf_be32(a, n, 2, &expr->key) && reg_parse(a, n, 1, &expr->dreg, &expr->has_dreg) &&
                reg_parse(a, n, expr->kind->op == OP_META ? 3 : 4, &expr->sreg, &expr->has_sreg) && expr->has_dreg != expr->has_sreg &&
                reg_holds(expr->has_dreg ? expr->dreg : expr->sreg, 4);
            if (expr->kind->op == OP_CT && ok) {
                const struct nlattr_ *way = netlink_attr_find(a, n, 3);
                expr->op = way != NULL && way->nla_len > sizeof(*way) ? *(const uint8_t *) (way + 1) : 0;
            }
            break;
        case OP_LOOKUP:
            if ((err = nf_string(a, n, 1, expr->name, sizeof(expr->name))) < 0)
                return err == _ENOENT ? _EINVAL : err;
            expr->flags = 0;
            (void) nf_be32(a, n, 5, &expr->flags);
            (void) nf_be32(a, n, 4, &expr->key);    // (NFTA_LOOKUP_SET_ID)
            expr->invert = (expr->flags & 1) != 0;
            ok = expr->flags <= 1 && reg_parse(a, n, 2, &expr->sreg, &expr->has_sreg) && expr->has_sreg && reg_holds(expr->sreg, 1) &&
                reg_parse(a, n, 3, &expr->dreg, &expr->has_dreg);
            break;
        case OP_FIB:
            ok = reg_parse(a, n, 1, &expr->dreg, &expr->has_dreg) && expr->has_dreg && reg_holds(expr->dreg, 4) &&
                nf_be32(a, n, 2, &expr->op) && nf_be32(a, n, 3, &expr->flags) && expr->op >= 1 && expr->op <= 3;
            break;
        case OP_NAT:
            ok = nf_be32(a, n, 1, &expr->op) && expr->op <= 1 && nf_be32(a, n, 2, &expr->key);
            expr->offset = 0;
            (void) nf_be32(a, n, 7, &expr->flags);
            bool has = false;
            uint8_t reg = 0;
            ok = ok && reg_parse(a, n, 3, &expr->sreg, &expr->has_sreg) && reg_parse(a, n, 5, &expr->sreg2, &expr->has_sreg2) &&
                reg_parse(a, n, 6, &reg, &has) && (!expr->has_sreg || reg_holds(expr->sreg, expr->key == NFPROTO_IPV6_ ? 16 : 4)) &&
                (!expr->has_sreg2 || reg_holds(expr->sreg2, 2)) && (!has || reg_holds(reg, 2));
            expr->dreg = has ? reg : expr->sreg2;
            break;
        case OP_MASQ:
        case OP_REDIR: {
            const uint16_t first = expr->kind->op == OP_MASQ ? 2 : 1;
            bool more = false;
            ok = reg_parse(a, n, first, &expr->sreg2, &expr->has_sreg2) && reg_parse(a, n, (uint16_t) (first + 1), &expr->dreg, &more) &&
                (!expr->has_sreg2 || reg_holds(expr->sreg2, 2)) && (!more || reg_holds(expr->dreg, 2));
            if (!more)
                expr->dreg = expr->sreg2;
            break;
        }
        case OP_COUNTER: {
            uint64_t count;
            if (nf_be64(a, n, 1, &count))
                atomic_store(&expr->bytes, count);
            if (nf_be64(a, n, 2, &count))
                atomic_store(&expr->packets, count);
            break;
        }
        case OP_LIMIT: {
            // How often is not counted: it is never over.
            const uint16_t flags_at = nf_expr_is(expr, "limit") ? 5 : 2;
            (void) nf_be32(a, n, flags_at, &expr->flags);
            expr->invert = (expr->flags & 1) != 0;
            break;
        }
        case OP_MATCH:
        case OP_TARGET: {
            const bool target = expr->kind->op == OP_TARGET;
            if ((err = nf_string(a, n, 1, expr->name, sizeof(expr->name))) < 0)
                return err == _ENOENT ? _EINVAL : err;
            const struct nlattr_ *info = netlink_attr_find(a, n, 3);
            if (!nf_be32(a, n, 2, &expr->revision) || info == NULL)
                return _EINVAL;
            if (!nf_xt_known(expr->name, expr->revision, target))
                return _ENOENT;
            if ((expr->info = nf_blob_of(info)) == NULL)
                return _ENOMEM;
            ok = expr->info->len >= xt_size(xt_find(expr->name, target), expr->revision);
            break;
        }
        case OP_NOTHING:
        case OP_REJECT:
            break;
    }
    return ok ? 0 : _EINVAL;
}

// ---- carrying it out ----------------------------------------------------------

struct asked {
    struct net_nf_flow *flow;
    enum net_nf_hook hook;
    const struct nf_table *table;
    uint8_t network[40], transport[20];
    uint32_t reg[NFT_REGS];
};

static size_t network_len(const struct net_nf_flow *flow) {
    return flow->v6 ? 40 : 20;
}

static size_t addr_len(const struct net_nf_flow *flow) {
    return flow->v6 ? 16 : 4;
}

static void headers_make(struct asked *ask) {
    const struct net_nf_flow *flow = ask->flow;
    memset(ask->network, 0, sizeof(ask->network));
    memset(ask->transport, 0, sizeof(ask->transport));
    uint8_t *ip = ask->network, *l4 = ask->transport;
    if (flow->v6) {
        ip[0] = 0x60;
        ip[4] = (uint8_t) ((flow->len - 40) >> 8);
        ip[5] = (uint8_t) (flow->len - 40);
        ip[6] = flow->proto;
        ip[7] = 64;
        memcpy(ip + 8, flow->src, 16);
        memcpy(ip + 24, flow->dst, 16);
    } else {
        ip[0] = 0x45;
        ip[2] = (uint8_t) (flow->len >> 8);
        ip[3] = (uint8_t) flow->len;
        ip[6] = 0x40;
        ip[8] = 64;
        ip[9] = flow->proto;
        memcpy(ip + 12, flow->src, 4);
        memcpy(ip + 16, flow->dst, 4);
    }
    if (flow->proto == IPPROTO_ICMP || flow->proto == IPPROTO_ICMPV6) {
        l4[0] = flow->icmp_type;
        memcpy(l4 + 4, &flow->sport, 2);
    } else {
        memcpy(l4, &flow->sport, 2);
        memcpy(l4 + 2, &flow->dport, 2);
        if (flow->proto == IPPROTO_TCP) {
            l4[12] = 0x50;
            l4[13] = 0x02;      // SYN
        }
    }
}

static void changed(struct asked *ask) {
    headers_make(ask);
}

static void reg_name(uint32_t *reg, const char *name) {
    char text[16] = "";
    if (name != NULL)
        snprintf(text, sizeof(text), "%s", name);
    memcpy(reg, text, sizeof(text));
}

// False: there is no such thing here, and the rule is over.
static bool meta_get(const struct asked *ask, const struct nf_expr *expr) {
    const struct net_nf_flow *flow = ask->flow;
    uint32_t *out = (uint32_t *) &ask->reg[expr->dreg], value = 0;
    switch (expr->key) {
        case 0: value = (uint32_t) flow->len; break;
        case 1: value = htons(flow->v6 ? 0x86dd : 0x0800); break;
        case 2: break;                      // priority
        case 3: value = flow->mark; break;
        case 4: value = (uint32_t) flow->in; break;
        case 5: value = (uint32_t) flow->out; break;
        case 6:
        case 7: {
            const char *name = expr->key == 6 ? flow->in_name : flow->out_name;
            if (!reg_holds(expr->dreg, 16))
                return false;
            reg_name(out, name);
            return name != NULL;
        }
        case 8: value = flow->in_name != NULL && strcmp(flow->in_name, "lo") == 0 ? 772 : 1; break;
        case 9: value = flow->out_name != NULL && strcmp(flow->out_name, "lo") == 0 ? 772 : 1; break;
        case 10:
        case 11:
            if (!flow->has_owner)
                return false;
            value = expr->key == 10 ? flow->uid : flow->gid;
            break;
        case 12: break;                     // nftrace
        case 15: value = flow->v6 ? NFPROTO_IPV6_ : NFPROTO_IPV4_; break;
        case 16: value = flow->proto; break;
        case 19: value = flow->dst_type == NET_NF_ADDR_MULTICAST ? 2 : flow->dst_type == NET_NF_ADDR_BROADCAST ? 1 : 0; break;
        case 20: case 21: case 22: case 23: break;  // cpu, the groups, cgroup
        case 24: value = arc4random(); break;
        default: return false;
    }
    *out = value;
    return true;
}

static bool ct_get(const struct asked *ask, const struct nf_expr *expr) {
    const struct net_nf_flow *flow = ask->flow;
    uint32_t *out = (uint32_t *) &ask->reg[expr->dreg], value = 0;
    // (The other direction is that of the replies, which are to come.)
    const bool reply = expr->op == 1;
    const uint8_t *src = reply ? flow->dst : flow->first_src, *dst = reply ? flow->src : flow->first_dst;
    switch (expr->key) {
        case 0: value = 8; break;           // new
        case 1: break;                      // the first direction
        case 2: value = (flow->snat ? 16u : 0) | (flow->dnat ? 32u : 0); break;
        case 3: value = flow->ct_mark; break;
        case 7: value = flow->v6 ? NFPROTO_IPV6_ : NFPROTO_IPV4_; break;
        case 8: case 9: case 19: case 20: case 21: case 22: {
            const bool is_src = expr->key == 8 || expr->key == 19 || expr->key == 21;
            if ((expr->key >= 21) != flow->v6 && expr->key >= 19)
                return false;
            if (!reg_holds(expr->dreg, (uint32_t) addr_len(flow)))
                return false;
            memcpy(out, is_src ? src : dst, addr_len(flow));
            return true;
        }
        case 10: value = flow->proto; break;
        case 11: value = reply ? flow->dport : flow->first_sport; break;
        case 12: value = reply ? flow->sport : flow->first_dport; break;
        case 14: case 15: case 17: break;   // packets, bytes, zone
        default: return false;
    }
    *out = value;
    return true;
}

static bool payload_get(const struct asked *ask, const struct nf_expr *expr) {
    const uint8_t *from;
    size_t size;
    static const uint8_t ethernet[14];
    switch (expr->key) {
        case 0: from = ethernet, size = sizeof(ethernet); break;
        case 1: from = ask->network, size = network_len(ask->flow); break;
        case 2: from = ask->transport, size = ask->flow->proto == IPPROTO_TCP ? 20 : 8; break;
        default: return false;
    }
    if (expr->offset > size || expr->len > size - expr->offset)
        return false;
    // (What is left of the last register is zero.)
    uint32_t *out = (uint32_t *) &ask->reg[expr->dreg];
    out[(expr->len - 1) / 4] = 0;
    memcpy(out, from + expr->offset, expr->len);
    return true;
}

static void bitwise(struct asked *ask, const struct nf_expr *expr) {
    // (The rest of the last register is changed along with it.)
    const uint32_t words = (expr->len + 3) / 4, len = words * 4;
    uint32_t in[NFT_DATA_MAX / 4], with[NFT_DATA_MAX / 4], more[NFT_DATA_MAX / 4], *out = &ask->reg[expr->dreg];
    memcpy(in, &ask->reg[expr->sreg], len);
    memcpy(more, expr->more, sizeof(more));
    if (expr->has_sreg2)
        memcpy(with, &ask->reg[expr->sreg2], len);
    else
        memcpy(with, expr->data, sizeof(with));
    uint32_t shift, carry = 0;
    memcpy(&shift, expr->data, 4);
    switch (expr->op) {
        case 0:
            for (uint32_t i = 0; i < words; i++)
                out[i] = (in[i] & with[i]) ^ more[i];
            break;
        case 1:
            for (uint32_t i = words; i-- > 0 && shift < 32; carry = shift != 0 ? in[i] >> (32 - shift) : 0)
                out[i] = in[i] << shift | carry;
            break;
        case 2:
            for (uint32_t i = 0; i < words && shift < 32; carry = shift != 0 ? in[i] << (32 - shift) : 0, i++)
                out[i] = in[i] >> shift | carry;
            break;
        default:
            for (uint32_t i = 0; i < words; i++)
                out[i] = expr->op == 3 ? in[i] & with[i] : expr->op == 4 ? in[i] | with[i] : in[i] ^ with[i];
    }
}

static void byteorder(struct asked *ask, const struct nf_expr *expr) {
    uint8_t in[NFT_DATA_MAX], *out = (uint8_t *) &ask->reg[expr->dreg];
    memcpy(in, &ask->reg[expr->sreg], expr->len);
    for (uint32_t i = 0; i + expr->offset <= expr->len; i += expr->offset)
        for (uint32_t b = 0; b < expr->offset; b++)
            out[i + b] = in[i + expr->offset - 1 - b];
}

// In a set of intervals each one begins at an element and ends before the next.
const struct nf_elem *nf_set_lookup(const struct nf_set *set, const uint8_t *key, uint32_t *work) {
    const struct nf_elem *best = NULL, *other = set->rest;
    if (set->n_ranges == 0 && !(set->flags & NFT_SET_INTERVAL_)) {
        best = nf_set_exact(set, key);
        return best != NULL ? best : other;
    }
    if (set->n_ranges == 0 && set->sorted != NULL) {
        int low = 0, high = set->n_sorted;
        while (low < high) {
            const int mid = low + (high - low) / 2;
            if (memcmp(set->sorted[mid]->key, key, set->key_len) <= 0)
                low = mid + 1;
            else
                high = mid;
        }
        best = low != 0 ? set->sorted[low - 1] : NULL;
        return best != NULL && !(best->flags & NFT_SET_ELEM_INTERVAL_END_) ? best : other;
    }
    *work += (uint32_t) set->n_elems / 4;
    for (int i = 0; i < set->n_elems; i++) {
        const struct nf_elem *elem = set->elems[i];
        if (elem->flags & NFT_SET_ELEM_CATCHALL_) {
            continue;
        } else if (elem->has_end) {
            // Each part of the key is in a range of its own.
            bool in = true;
            uint32_t at = 0;
            for (int f = 0; in && (f < set->n_fields || (f == 0 && at == 0)); f++) {
                const uint32_t len = set->n_fields != 0 ? set->fields[f] : set->key_len;
                if (at + len > NFT_DATA_MAX)
                    break;
                in = memcmp(key + at, elem->key + at, len) >= 0 && memcmp(key + at, elem->key_end + at, len) <= 0;
                at += (len + 3) & ~3u;
            }
            if (in)
                return elem;
        } else if (!(set->flags & NFT_SET_INTERVAL_)) {
            if (memcmp(elem->key, key, set->key_len) == 0)
                return elem;
        } else if (memcmp(elem->key, key, set->key_len) <= 0) {
            const int order = best == NULL ? 1 : memcmp(elem->key, best->key, set->key_len);
            // (One may end where the next one starts.)
            if (order > 0 || (order == 0 && (best->flags & NFT_SET_ELEM_INTERVAL_END_)))
                best = elem;
        }
    }
    return best != NULL && !(best->flags & NFT_SET_ELEM_INTERVAL_END_) ? best : other;
}

// A connection has its addresses changed once in each direction.
static void nat_dst(struct asked *ask, const uint8_t *addr, bool has_port, uint16_t low, uint16_t high) {
    struct net_nf_flow *flow = ask->flow;
    if (addr != NULL)
        memcpy(flow->dst, addr, addr_len(flow));
    if (has_port) {
        const uint16_t port = ntohs(flow->dport), from = ntohs(low), to = ntohs(high);
        if (port < from || port > to)
            flow->dport = htons((uint16_t) (from + (to > from ? arc4random_uniform((uint32_t) (to - from) + 1) : 0)));
    }
    flow->dnat = true;
    changed(ask);
}

static void nat_src(struct asked *ask, const uint8_t *addr, bool has_port, uint16_t low, uint16_t high) {
    struct net_nf_flow *flow = ask->flow;
    static const uint8_t none[16];
    if (addr != NULL && memcmp(addr, none, addr_len(flow)) != 0)
        memcpy(flow->src, addr, addr_len(flow));
    if (has_port) {
        const uint16_t port = ntohs(flow->sport), from = ntohs(low), to = ntohs(high);
        if (port < from || port > to)
            flow->sport = htons((uint16_t) (from + (to > from ? arc4random_uniform((uint32_t) (to - from) + 1) : 0)));
    }
    flow->snat = true;
    changed(ask);
}

static uint16_t reg_port(const struct asked *ask, uint8_t reg) {
    uint16_t port;
    memcpy(&port, &ask->reg[reg], 2);
    return port;
}

static const uint8_t *here_addr(const struct asked *ask) {
    static const uint8_t lo4[16] = {127, 0, 0, 1}, lo6[16] = {[15] = 1};
    // Where it came in, or for what is sent from here the loopback.
    return ask->hook == NET_NF_PREROUTING ? ask->flow->masquerade : ask->flow->v6 ? lo6 : lo4;
}

// ---- iptables' extensions, by their structures

static uint32_t get32(const uint8_t *at) {
    uint32_t value;
    memcpy(&value, at, 4);
    return value;
}

static uint16_t get16(const uint8_t *at) {
    uint16_t value;
    memcpy(&value, at, 2);
    return value;
}

static bool between(uint16_t port, const uint8_t *range, bool invert) {
    return (ntohs(port) >= get16(range) && ntohs(port) <= get16(range + 2)) != invert;
}

static bool masked(const struct net_nf_flow *flow, const uint8_t *addr, const uint8_t *with, const uint8_t *mask) {
    for (size_t i = 0; i < addr_len(flow); i++)
        if ((addr[i] ^ with[i]) & mask[i])
            return false;
    return true;
}

static bool conntrack_match(const struct net_nf_flow *flow, const uint8_t *info, uint32_t revision) {
    const uint16_t flags = get16(info + 146), invert = get16(info + 148);
    if (flags & 1) {
        const uint16_t want = revision == 1 ? info[150] : get16(info + 150);
        const uint16_t is = (uint16_t) (8 | (flow->snat ? 1 << 6 : 0) | (flow->dnat ? 1 << 7 : 0));
        if (((want & is) != 0) == ((invert & 1) != 0))
            return false;
    }
    if ((flags & 2) && (get16(info + 136) == flow->proto) == ((invert & 2) != 0))
        return false;
    const uint8_t *const sides[4] = {flow->first_src, flow->first_dst, flow->dst, flow->src};
    for (int i = 0; i < 4; i++)
        if ((flags & 4 << i) && masked(flow, sides[i], info + 32 * i, info + 32 * i + 16) == ((invert & 4 << i) != 0))
            return false;
    if (flags & 1 << 6) {
        const uint16_t want = revision == 1 ? info[151] : get16(info + 152);
        const uint16_t is = (uint16_t) ((flow->snat ? 16 : 0) | (flow->dnat ? 32 : 0));
        if (((want & is) != 0) == ((invert & 1 << 6) != 0))
            return false;
    }
    // (Only the first direction is asked about.)
    if ((flags & 1 << 12) && (invert & 1 << 12))
        return false;
    // (XT_CONNTRACK_ORIGSRC_PORT and the three after it, which are 8 to 11.)
    const uint16_t ports[4] = {flow->first_sport, flow->first_dport, flow->dport, flow->sport};
    for (int i = 0; i < 4; i++) {
        if (!(flags & 1 << (8 + i)))
            continue;
        const uint16_t low = get16(info + 138 + 2 * i), port = ports[i];
        const bool in = revision < 3 ? low == port :
            // (Its two ends are in host order there.)
            ntohs(port) >= low && ntohs(port) <= get16(info + 154 + 2 * i);
        if (in == ((invert & 1 << (8 + i)) != 0))
            return false;
    }
    return true;
}

static bool xt_match(const struct asked *ask, const struct nf_expr *expr) {
    const struct net_nf_flow *flow = ask->flow;
    const uint8_t *info = expr->info->data;
    const char *name = expr->name;
    if (strcmp(name, "conntrack") == 0)
        return conntrack_match(flow, info, expr->revision);
    if (strcmp(name, "state") == 0)
        return (get32(info) & 8) != 0;
    if (strcmp(name, "addrtype") == 0) {
        const uint32_t flags = expr->revision == 0 ? (get32(info + 4) != 0) | (get32(info + 8) != 0) << 1 : get32(info + 4);
        const uint16_t src = get16(info), dst = get16(info + 2);
        return (src == 0 || ((src & 1 << flow->src_type) != 0) != ((flags & 1) != 0)) &&
            (dst == 0 || ((dst & 1 << flow->dst_type) != 0) != ((flags & 2) != 0));
    }
    if (strcmp(name, "multiport") == 0) {
        bool in = false;
        for (int i = 0; i < info[1] && i < 15; i++) {
            const uint16_t low = get16(info + 2 + 2 * i);
            uint16_t high = low;
            if (info[32 + i] && i + 1 < 15)
                high = get16(info + 2 + 2 * ++i);
            const uint16_t sport = ntohs(flow->sport), dport = ntohs(flow->dport);
            in |= (info[0] != 1 && sport >= low && sport <= high) || (info[0] != 0 && dport >= low && dport <= high);
        }
        return in != (info[47] != 0);
    }
    if (strcmp(name, "mark") == 0)
        return ((flow->mark & get32(info + 4)) == get32(info)) != (info[8] != 0);
    if (strcmp(name, "tcp") == 0) {
        const uint8_t invert = info[11];
        return flow->proto == IPPROTO_TCP && between(flow->sport, info, invert & 1) && between(flow->dport, info + 4, invert & 2) &&
            ((0x02 & info[9]) == info[10]) != ((invert & 4) != 0);
    }
    if (strcmp(name, "udp") == 0)
        return flow->proto == IPPROTO_UDP && between(flow->sport, info, info[8] & 1) && between(flow->dport, info + 4, info[8] & 2);
    if (strcmp(name, "icmp") == 0 || strcmp(name, "icmp6") == 0)
        return (info[0] == 0xff || (flow->icmp_type == info[0] && info[1] == 0)) != ((info[3] & 1) != 0);
    if (strcmp(name, "iprange") == 0) {
        const size_t size = addr_len(flow);
        const uint8_t flags = info[64];
        return (!(flags & 1) || (memcmp(flow->src, info, size) >= 0 && memcmp(flow->src, info + 16, size) <= 0) != ((flags & 16) != 0)) &&
            (!(flags & 2) || (memcmp(flow->dst, info + 32, size) >= 0 && memcmp(flow->dst, info + 48, size) <= 0) != ((flags & 32) != 0));
    }
    if (strcmp(name, "owner") == 0) {
        if (!flow->has_owner)
            return false;
        return (!(info[16] & 1) || (flow->uid >= get32(info) && flow->uid <= get32(info + 4)) != ((info[17] & 1) != 0)) &&
            (!(info[16] & 2) || (flow->gid >= get32(info + 8) && flow->gid <= get32(info + 12)) != ((info[17] & 2) != 0));
    }
    return true;    // comment, limit
}

#define RANGE_MAP_IPS 1
#define RANGE_PROTO 2
#define RANGE_PROTO_OFFSET 32

static int32_t xt_target(struct asked *ask, const struct nf_expr *expr) {
    struct net_nf_flow *flow = ask->flow;
    const uint8_t *info = expr->info->data;
    const char *name = expr->name;
    const bool dst = strcmp(name, "DNAT") == 0 || strcmp(name, "REDIRECT") == 0;
    if (dst || strcmp(name, "SNAT") == 0 || strcmp(name, "MASQUERADE") == 0) {
        // Rev 0 has IPv4's old way to say it; the rest, and IPv6's, one for both.
        const bool old = expr->revision == 0 && !flow->v6;
        uint8_t addr[16] = {0};
        uint32_t flags;
        uint16_t low, high, base = 0;
        if (old) {
            flags = get32(info + 4);
            memcpy(addr, info + 8, 4);
            low = get16(info + 16);
            high = get16(info + 18);
        } else {
            if (expr->info->len < 40)
                return NFT_CONTINUE_;
            flags = get32(info);
            memcpy(addr, info + 4, 16);
            low = get16(info + 36);
            high = get16(info + 38);
            if (expr->info->len >= 42)
                base = get16(info + 40);
        }
        if (flags & RANGE_PROTO_OFFSET) {
            low = high = htons((uint16_t) (ntohs(low) + ntohs(flow->dport) - ntohs(base)));
            flags |= RANGE_PROTO;
        }
        if (strcmp(name, "MASQUERADE") == 0)
            nat_src(ask, flow->masquerade, (flags & RANGE_PROTO) != 0, low, high);
        else if (strcmp(name, "REDIRECT") == 0)
            nat_dst(ask, here_addr(ask), (flags & RANGE_PROTO) != 0, low, high);
        else if (dst)
            nat_dst(ask, (flags & RANGE_MAP_IPS) != 0 ? addr : NULL, (flags & RANGE_PROTO) != 0, low, high);
        else
            nat_src(ask, (flags & RANGE_MAP_IPS) != 0 ? addr : NULL, (flags & RANGE_PROTO) != 0, low, high);
        return NF_ACCEPT_;
    }
    if (strcmp(name, "MARK") == 0)
        flow->mark = (flow->mark & ~get32(info + 4)) ^ get32(info);
    else if (strcmp(name, "REJECT") == 0)
        return NFT_CONTINUE_ - 100;
    return NFT_CONTINUE_;
}

// ---- a chain

#define VERDICT_REJECT (NFT_CONTINUE_ - 100)
// Rules and expressions one connection may be asked about on all its way. More than
// anybody has; it is dropped then, for the lock is held all along.
#define WORK_MAX (1u << 20)

// What the chain says, or NFT_CONTINUE_ at its end.
static int32_t chain_ask(struct asked *ask, const struct nf_chain *chain, int depth) {
    struct net_nf_flow *flow = ask->flow;
    for (int r = 0; r < chain->n_rules; r++) {
        struct nf_rule *rule = chain->rules[r];
        bool on = true;
        flow->work += 1 + (uint32_t) rule->n_exprs;
        if (flow->work > WORK_MAX)
            return NF_DROP_;
        for (int e = 0; on && e < rule->n_exprs; e++) {
            struct nf_expr *expr = &rule->exprs[e];
            const struct nf_verdict *verdict = NULL;
            int32_t said = NFT_CONTINUE_;
            switch (expr->kind->op) {
                case OP_BITWISE: bitwise(ask, expr); break;
                case OP_BYTEORDER: byteorder(ask, expr); break;
                case OP_CMP: {
                    const int order = memcmp(&ask->reg[expr->sreg], expr->data, expr->len);
                    static const bool holds[6][3] = {   // below, the same, above
                        {false, true, false}, {true, false, true}, {true, false, false},
                        {true, true, false}, {false, false, true}, {false, true, true},
                    };
                    on = holds[expr->op][order < 0 ? 0 : order == 0 ? 1 : 2];
                    break;
                }
                case OP_RANGE: {
                    const uint32_t *value = &ask->reg[expr->sreg];
                    on = (memcmp(value, expr->data, expr->len) >= 0 && memcmp(value, expr->more, expr->len) <= 0) == (expr->op == 0);
                    break;
                }
                case OP_COUNTER:
                    atomic_fetch_add(&expr->packets, 1);
                    atomic_fetch_add(&expr->bytes, flow->len);
                    break;
                case OP_CT:
                    if (expr->has_dreg)
                        on = ct_get(ask, expr);
                    else if (expr->key == 3)
                        flow->ct_mark = ask->reg[expr->sreg];
                    break;
                case OP_META:
                    if (expr->has_dreg)
                        on = meta_get(ask, expr);
                    else if (expr->key == 3)
                        flow->mark = ask->reg[expr->sreg];
                    break;
                case OP_PAYLOAD:
                    if (expr->has_dreg)
                        on = payload_get(ask, expr);
                    break;
                case OP_FIB: {
                    // (Where it would go back to is where it came in.)
                    const bool source = (expr->flags & 1) != 0;
                    uint32_t value = expr->op == 3 ? (source ? flow->src_type : flow->dst_type) : (uint32_t) flow->in;
                    if (expr->op == 2 && reg_holds(expr->dreg, 16))
                        reg_name(&ask->reg[expr->dreg], flow->in_name);
                    else
                        ask->reg[expr->dreg] = value;
                    break;
                }
                case OP_IMMEDIATE:
                    if (expr->verdict != NULL)
                        verdict = expr->verdict;
                    else
                        memcpy(&ask->reg[expr->dreg], expr->data, expr->len);
                    break;
                case OP_LOOKUP: {
                    const struct nf_set *set = nf_set_find(ask->table, expr->name);
                    uint8_t key[NFT_DATA_MAX] = {0};
                    if (set != NULL && reg_holds(expr->sreg, set->key_len))
                        memcpy(key, &ask->reg[expr->sreg], set->key_len);
                    const struct nf_elem *elem = set != NULL ? nf_set_lookup(set, key, &flow->work) : NULL;
                    on = (elem != NULL) != expr->invert;
                    if (on && elem != NULL && expr->has_dreg) {
                        if (elem->verdict != NULL)
                            verdict = elem->verdict;
                        else if (reg_holds(expr->dreg, set->data_len))
                            memcpy(&ask->reg[expr->dreg], elem->data, set->data_len);
                    }
                    break;
                }
                case OP_LIMIT:
                    on = !expr->invert;
                    break;
                case OP_MATCH: on = xt_match(ask, expr); break;
                case OP_TARGET: said = xt_target(ask, expr); break;
                case OP_NAT: {
                    const uint8_t *addr = expr->has_sreg ? (const uint8_t *) &ask->reg[expr->sreg] : NULL;
                    const uint16_t low = expr->has_sreg2 ? reg_port(ask, expr->sreg2) : 0;
                    const uint16_t high = expr->has_sreg2 ? reg_port(ask, expr->dreg) : 0;
                    if (expr->key != (flow->v6 ? NFPROTO_IPV6_ : NFPROTO_IPV4_))
                        on = false;
                    else
                        (expr->op == 1 ? nat_dst : nat_src)(ask, addr, expr->has_sreg2, low, high);
                    if (on)
                        said = NF_ACCEPT_;
                    break;
                }
                case OP_MASQ:
                case OP_REDIR: {
                    const uint16_t low = expr->has_sreg2 ? reg_port(ask, expr->sreg2) : 0;
                    const uint16_t high = expr->has_sreg2 ? reg_port(ask, expr->dreg) : 0;
                    if (expr->kind->op == OP_MASQ)
                        nat_src(ask, flow->masquerade, expr->has_sreg2, low, high);
                    else
                        nat_dst(ask, here_addr(ask), expr->has_sreg2, low, high);
                    said = NF_ACCEPT_;
                    break;
                }
                case OP_REJECT: said = VERDICT_REJECT; break;
                case OP_NOTHING: break;
            }
            if (verdict != NULL && (verdict->code == NFT_JUMP_ || verdict->code == NFT_GOTO_)) {
                const struct nf_chain *to = nf_chain_find(ask->table, verdict->chain);
                said = to != NULL && depth + 1 < NFT_DEPTH_MAX ? chain_ask(ask, to, depth + 1) : NF_DROP_;
                // (Past the end of one that was gone to, what called this one goes on;
                // from one that was jumped to it is the next rule.)
                if (said != NFT_CONTINUE_ || verdict->code == NFT_GOTO_)
                    return said;
                on = false;
            } else if (verdict != NULL && verdict->code == NFT_BREAK_) {
                on = false;
            } else if (verdict != NULL && verdict->code == NFT_RETURN_) {
                return NFT_CONTINUE_;
            } else if (verdict != NULL && verdict->code != NFT_CONTINUE_) {
                return verdict->code;
            } else if (said != NFT_CONTINUE_) {
                return said;
            }
        }
    }
    return NFT_CONTINUE_;
}

enum net_nf_verdict nf_ruleset_ask(const struct nf_ruleset *set, enum net_nf_hook hook, struct net_nf_flow *flow) {
    struct asked ask = {.flow = flow, .hook = hook};
    if (flow->len == 0)
        flow->len = (flow->v6 ? 40 : 20) + (flow->proto == IPPROTO_TCP ? 40 : 36);
    for (int i = 0; i < set->hooks[hook].n; i++) {
        const struct nf_table *table = set->hooks[hook].list[i].table;
        struct nf_chain *chain = set->hooks[hook].list[i].chain;
        flow->work++;
        if ((table->flags & 1) || (table->family != NFPROTO_INET_ && table->family != (flow->v6 ? NFPROTO_IPV6_ : NFPROTO_IPV4_)))
            continue;
        // One that has its new address is asked about no other.
        if (strcmp(chain->type, "nat") == 0 && (hook == NET_NF_PREROUTING || hook == NET_NF_OUTPUT ? flow->dnat : flow->snat))
            continue;
        ask.table = table;
        headers_make(&ask);
        int32_t said = chain_ask(&ask, chain, 0);
        if (said == NFT_CONTINUE_) {
            said = (int32_t) chain->policy;
            if (chain->counted) {
                atomic_fetch_add(&chain->packets, 1);
                atomic_fetch_add(&chain->bytes, flow->len);
            }
        }
        if (said == VERDICT_REJECT)
            return NET_NF_REJECT;
        // (Handed to a program that is not asked, or stolen: gone.)
        if (said != NF_ACCEPT_)
            return NET_NF_DROP;
    }
    return NET_NF_ACCEPT;
}

// ---- which ports rules are about

static void ports_add(uint16_t *ports, int max, int *n, unsigned from, unsigned to) {
    // (A wide range is not a list of what is published.)
    if (to < from || to - from > 1024)
        return;
    for (unsigned port = from; port <= to && *n < max; port++) {
        bool there = port == 0;
        for (int i = 0; i < *n && !there; i++)
            there = ports[i] == port;
        if (!there)
            ports[(*n)++] = (uint16_t) port;
    }
}

int nf_ruleset_ports(const struct nf_ruleset *set, uint16_t *ports, int max) {
    int n = 0;
    for (int t = 0; t < set->n_tables; t++) {
        const struct nf_table *table = set->tables[t];
        for (int c = 0; c < table->n_chains; c++) {
            for (int r = 0; r < table->chains[c]->n_rules; r++) {
                const struct nf_rule *rule = table->chains[c]->rules[r];
                int reg = -1;
                unsigned low = 0;
                for (int e = 0; e < rule->n_exprs; e++) {
                    const struct nf_expr *expr = &rule->exprs[e];
                    const unsigned value = (unsigned) expr->data[0] << 8 | expr->data[1];
                    switch (expr->kind->op) {
                        case OP_PAYLOAD:
                            reg = expr->has_dreg && expr->key == 2 && expr->offset == 2 && expr->len == 2 ? expr->dreg : -1;
                            break;
                        case OP_CMP:
                            if (expr->sreg != reg || expr->len != 2)
                                break;
                            if (expr->op == 0)
                                ports_add(ports, max, &n, value, value);
                            else if (expr->op == 5)
                                low = value;
                            else if (expr->op == 3 && low != 0)
                                ports_add(ports, max, &n, low, value);
                            break;
                        case OP_RANGE:
                            if (expr->sreg == reg && expr->len == 2 && expr->op == 0)
                                ports_add(ports, max, &n, value, (unsigned) expr->more[0] << 8 | expr->more[1]);
                            break;
                        case OP_LOOKUP: {
                            const struct nf_set *of = expr->sreg == reg ? nf_set_find(table, expr->name) : NULL;
                            for (int i = 0; of != NULL && i < of->n_elems; i++) {
                                const unsigned key = (unsigned) of->elems[i]->key[0] << 8 | of->elems[i]->key[1];
                                if (!(of->elems[i]->flags & NFT_SET_ELEM_INTERVAL_END_))
                                    ports_add(ports, max, &n, key, key);
                            }
                            break;
                        }
                        case OP_MATCH: {
                            const uint8_t *info = expr->info->data;
                            if (strcmp(expr->name, "tcp") == 0 || strcmp(expr->name, "udp") == 0)
                                ports_add(ports, max, &n, get16(info + 4), get16(info + 6));
                            else if (strcmp(expr->name, "multiport") == 0 && info[0] != 0)
                                for (int i = 0; i < info[1] && i < 15; i++) {
                                    const unsigned from = get16(info + 2 + 2 * i);
                                    if (info[32 + i] && i + 1 < 15)
                                        ports_add(ports, max, &n, from, get16(info + 2 + 2 * ++i));
                                    else
                                        ports_add(ports, max, &n, from, from);
                                }
                            break;
                        }
                        default: break;
                    }
                }
            }
        }
    }
    return n;
}
