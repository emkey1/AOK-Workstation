#ifndef FS_SOCK_NF_TABLES_H
#define FS_SOCK_NF_TABLES_H

// What fs/sock/nf_tables.c keeps and fs/sock/nf_rules.c makes sense of.

#include <stdatomic.h>
#include "fs/net_nf.h"

struct nlattr_;

#define NFPROTO_INET_ 1
#define NFPROTO_IPV4_ 2
#define NFPROTO_ARP_ 3
#define NFPROTO_NETDEV_ 5
#define NFPROTO_BRIDGE_ 7
#define NFPROTO_IPV6_ 10

#define NFT_NAME_MAX 256
#define NFT_REGS 20             // of 4 bytes: the verdict's four, and sixteen
#define NFT_DATA_MAX 64

enum { NF_DROP_ = 0, NF_ACCEPT_ = 1, NFT_CONTINUE_ = -1, NFT_BREAK_ = -2, NFT_JUMP_ = -3, NFT_GOTO_ = -4, NFT_RETURN_ = -5 };

#define NFT_SET_ANONYMOUS_ 0x1
#define NFT_SET_INTERVAL_ 0x4
#define NFT_SET_MAP_ 0x8
#define NFT_SET_ELEM_INTERVAL_END_ 0x1
#define NFT_SET_ELEM_CATCHALL_ 0x2
#define NFT_DATA_VERDICT_ 0xffffff00u

// Bytes as they were sent, to be told again.
struct nf_blob {
    size_t len;
    uint8_t data[];
};

struct nf_verdict {
    int32_t code;
    char chain[NFT_NAME_MAX];
};

struct nf_expr {
    const struct nf_expr_kind *kind;
    struct nf_blob *raw;        // its NFTA_EXPR_DATA, or NULL
    uint8_t sreg, sreg2, dreg;  // as numbers of 4-byte ones
    bool has_dreg, has_sreg, has_sreg2, invert;
    uint32_t len, op, key, offset, flags;
    uint8_t data[NFT_DATA_MAX], more[NFT_DATA_MAX];
    struct nf_verdict *verdict; // of an immediate one
    char name[NFT_NAME_MAX];    // a set, or an extension of iptables'
    uint32_t revision;
    struct nf_blob *info;       // the extension's own
    _Atomic uint64_t packets, bytes;
};

struct nf_rule {
    atomic_int refs;
    uint64_t handle;
    uint32_t id;
    struct nf_blob *userdata;
    int n_exprs;
    struct nf_expr exprs[];
};

struct nf_chain {
    char name[NFT_NAME_MAX];
    uint64_t handle;
    uint32_t id, flags;
    bool base;
    uint32_t hook;
    int32_t priority;
    uint32_t policy;
    char type[32];
    struct nf_blob *hook_raw, *userdata;
    bool counted;
    _Atomic uint64_t packets, bytes;
    struct nf_rule **rules;
    int n_rules, room;
};

struct nf_elem {
    atomic_int refs;
    uint32_t flags;
    uint8_t key[NFT_DATA_MAX], key_end[NFT_DATA_MAX], data[NFT_DATA_MAX];
    bool has_end;
    struct nf_verdict *verdict;
    struct nf_blob *raw;
};

struct nf_set {
    char name[NFT_NAME_MAX];
    uint64_t handle;
    uint32_t id, flags, key_type, key_len, data_type, data_len, policy, gc, object_type;
    uint64_t timeout;
    uint8_t fields[16];         // of a key that is several: their lengths
    int n_fields;
    struct nf_blob *userdata, *desc;
    struct nf_elem **elems;
    int n_elems, room;
};

struct nf_object {
    atomic_int refs;
    char name[NFT_NAME_MAX];
    uint64_t handle;
    uint32_t type;
    struct nf_blob *data, *userdata;
};

struct nf_table {
    char name[NFT_NAME_MAX];
    uint8_t family;
    uint32_t flags;
    uint64_t handle, last_handle;
    struct nf_blob *userdata;
    struct nf_chain **chains;
    int n_chains, room_chains;
    struct nf_set **sets;
    int n_sets, room_sets;
    struct nf_object **objects;
    int n_objects, room_objects;
};

struct nf_ruleset {
    struct nf_table **tables;
    int n_tables, room;
    uint64_t last_handle;
};

struct nf_chain *nf_chain_find(const struct nf_table *table, const char *name);
struct nf_set *nf_set_find(const struct nf_table *table, const char *name);

struct nf_blob *nf_blob_of(const struct nlattr_ *attr);
// Attributes in network order; false for one that is not there or too short.
bool nf_be32(const void *attrs, size_t len, uint16_t type, uint32_t *out);
bool nf_be64(const void *attrs, size_t len, uint16_t type, uint64_t *out);
// 0, ENOENT without one, EINVAL for one that is too long.
int nf_string(const void *attrs, size_t len, uint16_t type, char *out, size_t size);
// The bytes of an NFTA_DATA_VALUE in the attribute `type`.
int nf_value(const void *attrs, size_t len, uint16_t type, uint8_t *out, uint32_t *value_len);
int nf_verdict_parse(const struct nlattr_ *attr, struct nf_verdict **out, uint32_t *chain_id);

// ---- fs/sock/nf_rules.c

// NFTA_EXPR_NAME and NFTA_EXPR_DATA. ENOENT for a kind there is not.
int nf_expr_parse(struct nf_expr *expr, const char *name, const struct nlattr_ *data);
const char *nf_expr_name(const struct nf_expr *expr);
// The element that has a key, or NULL.
const struct nf_elem *nf_set_lookup(const struct nf_set *set, const uint8_t *key);
bool nf_expr_is(const struct nf_expr *expr, const char *name);
void nf_expr_free(struct nf_expr *expr);
// Is there an extension of iptables' of this name?
bool nf_xt_known(const char *name, uint32_t revision, bool target);
enum net_nf_verdict nf_ruleset_ask(const struct nf_ruleset *set, enum net_nf_hook hook, struct net_nf_flow *flow);
int nf_ruleset_ports(const struct nf_ruleset *set, uint16_t *ports, int max);

#endif
