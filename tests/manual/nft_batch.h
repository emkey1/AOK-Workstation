// nf_tables' messages, made by hand: what nft sends, and what it would not.
#ifndef NFT_BATCH_H
#define NFT_BATCH_H

#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nf_tables_compat.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#pragma GCC diagnostic ignored "-Wunused-function"

static int nft_family = NFPROTO_IPV4;
static char batch[262144];
static size_t batch_len;
static struct nlmsghdr *batch_msg;

static void msg_begin(int type, int flags, int family, int res_id) {
    batch_msg = (struct nlmsghdr *) (batch + batch_len);
    memset(batch_msg, 0, 256);
    batch_msg->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    batch_msg->nlmsg_type = (uint16_t) type;
    batch_msg->nlmsg_flags = (uint16_t) (NLM_F_REQUEST | flags);
    batch_msg->nlmsg_seq = 7;
    struct nfgenmsg *g = NLMSG_DATA(batch_msg);
    g->nfgen_family = (uint8_t) family;
    g->res_id = htons((uint16_t) res_id);
}

static void msg_end(void) { batch_len += NLMSG_ALIGN(batch_msg->nlmsg_len); }

static struct nlattr *put(int type, const void *data, size_t len) {
    struct nlattr *a = (struct nlattr *) ((char *) batch_msg + NLMSG_ALIGN(batch_msg->nlmsg_len));
    memset(a, 0, NLA_ALIGN(NLA_HDRLEN + len));
    a->nla_type = (uint16_t) type;
    a->nla_len = (uint16_t) (NLA_HDRLEN + len);
    if (len != 0)
        memcpy((char *) a + NLA_HDRLEN, data, len);
    batch_msg->nlmsg_len = NLMSG_ALIGN(batch_msg->nlmsg_len) + NLA_ALIGN(a->nla_len);
    return a;
}

static struct nlattr *nest(int type) { return put(type | NLA_F_NESTED, NULL, 0); }
static void nest_end(struct nlattr *a) {
    a->nla_len = (uint16_t) ((char *) batch_msg + batch_msg->nlmsg_len - (char *) a);
}
static void put_str(int type, const char *s) { put(type, s, strlen(s) + 1); }
static void put_u32(int type, uint32_t v) { v = htonl(v); put(type, &v, sizeof(v)); }

static void batch_start(void) {
    batch_len = 0;
    msg_begin(NFNL_MSG_BATCH_BEGIN, 0, AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
    msg_end();
}

// The first error of the batch, or 0.
static int batch_send(void) {
    msg_begin(NFT_MSG_GETGEN | NFNL_SUBSYS_NFTABLES << 8, 0, AF_UNSPEC, 0);
    batch_msg->nlmsg_type = NFNL_MSG_BATCH_END;
    ((struct nfgenmsg *) NLMSG_DATA(batch_msg))->res_id = htons(NFNL_SUBSYS_NFTABLES);
    msg_end();
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return -errno;
    int err = 0;
    int room = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &room, sizeof(room));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room));
    if (send(fd, batch, batch_len, 0) < 0)
        err = -errno;
    char buf[8192];
    ssize_t n;
    while (err == 0 && (n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK(h, (unsigned) n); h = NLMSG_NEXT(h, n))
            if (h->nlmsg_type == NLMSG_ERROR && err == 0)
                err = ((struct nlmsgerr *) NLMSG_DATA(h))->error;
    close(fd);
    return err;
}

static void nft_table(int msg, const char *table) {
    msg_begin(msg | NFNL_SUBSYS_NFTABLES << 8, (msg == NFT_MSG_NEWTABLE ? NLM_F_CREATE : 0) | NLM_F_ACK, nft_family, 0);
    put_str(NFTA_TABLE_NAME, table);
    msg_end();
}

static void nft_chain(const char *table, const char *chain, const char *type, int hook, int prio) {
    msg_begin(NFT_MSG_NEWCHAIN | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_ACK, nft_family, 0);
    put_str(NFTA_CHAIN_TABLE, table);
    put_str(NFTA_CHAIN_NAME, chain);
    struct nlattr *h = nest(NFTA_CHAIN_HOOK);
    put_u32(NFTA_HOOK_HOOKNUM, (uint32_t) hook);
    put_u32(NFTA_HOOK_PRIORITY, (uint32_t) prio);
    nest_end(h);
    put_str(NFTA_CHAIN_TYPE, type);
    msg_end();
}

static struct nlattr *rule_list;
static void rule_begin(const char *table, const char *chain) {
    msg_begin(NFT_MSG_NEWRULE | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, nft_family, 0);
    put_str(NFTA_RULE_TABLE, table);
    put_str(NFTA_RULE_CHAIN, chain);
    rule_list = nest(NFTA_RULE_EXPRESSIONS);
}
static void rule_end(void) { nest_end(rule_list); msg_end(); }

static struct nlattr *expr_elem;
static struct nlattr *expr(const char *name) {
    expr_elem = nest(NFTA_LIST_ELEM);
    put_str(NFTA_EXPR_NAME, name);
    return nest(NFTA_EXPR_DATA);
}
static void expr_end(struct nlattr *e) { nest_end(e); nest_end(expr_elem); }

static void cmp_eq(const void *value, size_t len) {
    struct nlattr *e = expr("cmp");
    put_u32(NFTA_CMP_SREG, NFT_REG_1);
    put_u32(NFTA_CMP_OP, NFT_CMP_EQ);
    struct nlattr *d = nest(NFTA_CMP_DATA);
    put(NFTA_DATA_VALUE, value, len);
    nest_end(d);
    expr_end(e);
}

static void load_payload(int base, uint32_t offset, uint32_t len) {
    struct nlattr *e = expr("payload");
    put_u32(NFTA_PAYLOAD_DREG, NFT_REG_1);
    put_u32(NFTA_PAYLOAD_BASE, (uint32_t) base);
    put_u32(NFTA_PAYLOAD_OFFSET, offset);
    put_u32(NFTA_PAYLOAD_LEN, len);
    expr_end(e);
}

static void verdict_put(int32_t code, const char *chain) {
    struct nlattr *v = nest(NFTA_DATA_VERDICT);
    put_u32(NFTA_VERDICT_CODE, (uint32_t) code);
    if (chain != NULL)
        put_str(NFTA_VERDICT_CHAIN, chain);
    nest_end(v);
}

static void verdict(int32_t code, const char *chain) {
    struct nlattr *e = expr("immediate");
    put_u32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
    struct nlattr *d = nest(NFTA_IMMEDIATE_DATA);
    verdict_put(code, chain);
    nest_end(d);
    expr_end(e);
}

#endif
