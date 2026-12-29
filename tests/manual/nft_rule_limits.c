// nf_tables rules that are wrong, or endless, or many: what an ordinary user may
// send from a user namespace of their own, by hand, since nft sends none of it.
//
//   none      an expression that is to move no bytes is refused (AOK wrote 4 GB
//             away from its registers for one), and so is one whose bytes do not
//             fit the registers, or a set's its key; one byte's mask is taken
//   verdicts  `continue` from a map goes on with the rule; a chain that was
//             jumped to comes back to the next rule, not to the rest of this one
//   loops     chains that go round are refused, by a rule, by a map's element and
//             by the rule that looks a map up; so is the sixteenth jump
//   many      jumps enough to never come to an end are refused, and rules enough
//             to are dropped (on AOK alone: other kernels may well try)
//   sets      50000 elements go in, are found, and go again, in no great time
//   order     rules put first, last, before and after another, and taken away,
//             are told in the order that makes
//   long      a connection gets past 60000 rules that are for others
//   old       iptables' conntrack match is as long as its revision says
//   noise     rules made of random bytes and numbers (on AOK alone)
//
// "nft_rule_limits show" prints each answer.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <time.h>
#include <stdio.h>
#include "nft_batch.h"

#define NAME "nft_rule_limits"
static int failures;
static bool show;

static void answer(const char *what, int got, bool right) {
    if (show || !right)
        printf(NAME ": %s: %s%s\n", what, got == 0 ? "taken" : strerror(-got), right ? "" : "   <- WRONG");
    failures += !right;
}
#define TAKEN(what, err) do { int e_ = (err); answer(what, e_, e_ == 0); } while (0)
#define REFUSED(what, err, want) do { int e_ = (err); answer(what, e_, e_ == (want)); } while (0)
// (A loop is ELOOP to some kernels and one jump too many to others.)
#define ENDLESS(what, err) do { int e_ = (err); answer(what, e_, e_ == -ELOOP || e_ == -EMLINK); } while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + (double) t.tv_nsec / 1e9;
}

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n < 0 ? -1 : 0;
}

// ---- a datagram to a port here: 0 when it is let out

static int sender, receiver[3];
static const uint16_t ports[3] = {4001, 4002, 4003};

static int says(int which) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(ports[which]), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    // (A socket of its own each time: what a connection was told once, it stays told.)
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int err = sendto(fd, "x", 1, 0, (struct sockaddr *) &to, sizeof(to)) == 1 ? 0 : -errno;
    close(fd);
    struct pollfd p = {.fd = receiver[which], .events = POLLIN};
    char c;
    if (err == 0 && (poll(&p, 1, 2000) != 1 || read(receiver[which], &c, 1) != 1))
        err = -ETIMEDOUT;
    return err;
}

// ---- rules

static void fresh(void) {
    batch_start();
    nft_table(NFT_MSG_DELTABLE, "t");
    (void) batch_send();
    batch_start();
    nft_table(NFT_MSG_NEWTABLE, "t");
    nft_chain("t", "out", "filter", NF_INET_LOCAL_OUT, 0);
}

static void plain_chain(const char *name) {
    msg_begin(NFT_MSG_NEWCHAIN | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, 0);
    put_str(NFTA_CHAIN_TABLE, "t");
    put_str(NFTA_CHAIN_NAME, name);
    msg_end();
}

static void jump(const char *from, const char *to, int code) {
    rule_begin("t", from);
    verdict(code, to);
    rule_end();
}

static void set_make(const char *name, uint32_t flags, uint32_t key_len, uint32_t data_type, uint32_t data_len) {
    msg_begin(NFT_MSG_NEWSET | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, 0);
    put_str(NFTA_SET_TABLE, "t");
    put_str(NFTA_SET_NAME, name);
    put_u32(NFTA_SET_FLAGS, flags);
    put_u32(NFTA_SET_KEY_TYPE, 0);
    put_u32(NFTA_SET_KEY_LEN, key_len);
    if (flags & NFT_SET_MAP) {
        put_u32(NFTA_SET_DATA_TYPE, data_type);
        put_u32(NFTA_SET_DATA_LEN, data_len);
    }
    put_u32(NFTA_SET_ID, 1);
    msg_end();
}

static struct nlattr *elem_list;
static void elems_begin(int msg, const char *set) {
    msg_begin(msg | NFNL_SUBSYS_NFTABLES << 8, (msg == NFT_MSG_NEWSETELEM ? NLM_F_CREATE : 0) | NLM_F_ACK, NFPROTO_IPV4, 0);
    put_str(NFTA_SET_ELEM_LIST_TABLE, "t");
    put_str(NFTA_SET_ELEM_LIST_SET, set);
    elem_list = nest(NFTA_SET_ELEM_LIST_ELEMENTS);
}
static void elems_end(void) { nest_end(elem_list); msg_end(); }
static struct nlattr *elem_begin(const void *key, size_t len) {
    struct nlattr *e = nest(NFTA_LIST_ELEM);
    struct nlattr *k = nest(NFTA_SET_ELEM_KEY);
    put(NFTA_DATA_VALUE, key, len);
    nest_end(k);
    return e;
}
static void elem(const void *key, size_t len) { nest_end(elem_begin(key, len)); }
static void elem_verdict(uint16_t port, int32_t code, const char *chain) {
    port = htons(port);
    struct nlattr *e = elem_begin(&port, 2);
    struct nlattr *d = nest(NFTA_SET_ELEM_DATA);
    verdict_put(code, chain);
    nest_end(d);
    nest_end(e);
}

static void lookup(const char *set, uint32_t sreg, int dreg) {
    struct nlattr *e = expr("lookup");
    put_str(NFTA_LOOKUP_SET, set);
    put_u32(NFTA_LOOKUP_SREG, sreg);
    if (dreg >= 0)
        put_u32(NFTA_LOOKUP_DREG, (uint32_t) dreg);
    put_u32(NFTA_LOOKUP_SET_ID, 1);
    expr_end(e);
}

static void dport_lookup(const char *chain, const char *set) {
    rule_begin("t", chain);
    load_payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2);
    lookup(set, NFT_REG_1, NFT_REG_VERDICT);
    rule_end();
}

static void payload(uint32_t reg, uint32_t len) {
    struct nlattr *e = expr("payload");
    put_u32(NFTA_PAYLOAD_DREG, reg);
    put_u32(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
    put_u32(NFTA_PAYLOAD_OFFSET, 0);
    put_u32(NFTA_PAYLOAD_LEN, len);
    expr_end(e);
}

static int payload_rule(uint32_t reg, uint32_t len) {
    fresh();
    rule_begin("t", "out");
    payload(reg, len);
    rule_end();
    return batch_send();
}

static int bitwise_rule(uint32_t len, uint32_t mask_len) {
    static const uint8_t bytes[64];
    fresh();
    rule_begin("t", "out");
    payload(NFT_REG_1, 16);     // (newer kernels read no register that nothing is in)
    struct nlattr *e = expr("bitwise");
    put_u32(NFTA_BITWISE_SREG, NFT_REG_1);
    put_u32(NFTA_BITWISE_DREG, NFT_REG_1);
    put_u32(NFTA_BITWISE_LEN, len);
    struct nlattr *d = nest(NFTA_BITWISE_MASK);
    put(NFTA_DATA_VALUE, bytes, mask_len);
    nest_end(d);
    d = nest(NFTA_BITWISE_XOR);
    put(NFTA_DATA_VALUE, bytes, mask_len);
    nest_end(d);
    expr_end(e);
    rule_end();
    return batch_send();
}

static int shift_rule(uint32_t len, uint32_t by) {
    fresh();
    rule_begin("t", "out");
    payload(NFT_REG_1, 16);     // (newer kernels read no register that nothing is in)
    struct nlattr *e = expr("bitwise");
    put_u32(NFTA_BITWISE_SREG, NFT_REG_1);
    put_u32(NFTA_BITWISE_DREG, NFT_REG_1);
    put_u32(NFTA_BITWISE_LEN, len);
    put_u32(NFTA_BITWISE_OP, NFT_BITWISE_LSHIFT);
    struct nlattr *d = nest(NFTA_BITWISE_DATA);
    put(NFTA_DATA_VALUE, &by, 4);
    nest_end(d);
    expr_end(e);
    rule_end();
    return batch_send();
}

static int byteorder_rule(uint32_t len) {
    fresh();
    rule_begin("t", "out");
    payload(NFT_REG_1, 16);     // (newer kernels read no register that nothing is in)
    struct nlattr *e = expr("byteorder");
    put_u32(NFTA_BYTEORDER_SREG, NFT_REG_1);
    put_u32(NFTA_BYTEORDER_DREG, NFT_REG_1);
    put_u32(NFTA_BYTEORDER_OP, NFT_BYTEORDER_NTOH);
    put_u32(NFTA_BYTEORDER_LEN, len);
    put_u32(NFTA_BYTEORDER_SIZE, 2);
    expr_end(e);
    rule_end();
    return batch_send();
}

static int verdict_rule(int32_t code) {
    fresh();
    rule_begin("t", "out");
    verdict(code, NULL);
    rule_end();
    return batch_send();
}

static int lookup_rule(uint32_t key_len, uint32_t sreg) {
    fresh();
    set_make("s", 0, key_len, 0, 0);
    rule_begin("t", "out");
    payload(sreg, 4);
    lookup("s", sreg, -1);
    rule_end();
    return batch_send();
}

static void none(void) {
    REFUSED("payload of 0 bytes", payload_rule(NFT_REG32_00, 0), -EINVAL);
    TAKEN("payload of 4 bytes", payload_rule(NFT_REG32_00, 4));
    TAKEN("payload into the last register", payload_rule(NFT_REG32_15, 4));
    REFUSED("payload past the last register", payload_rule(NFT_REG32_15, 8), -ERANGE);
    REFUSED("bitwise of 0 bytes", bitwise_rule(0, 4), -EINVAL);
    TAKEN("bitwise of 1 byte", bitwise_rule(1, 1));
    REFUSED("bitwise with a longer mask", bitwise_rule(1, 4), -EINVAL);
    TAKEN("a shift by 31", shift_rule(4, 31));
    REFUSED("a shift by 32", shift_rule(4, 32), -EINVAL);
    REFUSED("byteorder of 0 bytes", byteorder_rule(0), -EINVAL);
    TAKEN("byteorder of 2 bytes", byteorder_rule(2));
    TAKEN("a set's key from the registers", lookup_rule(4, NFT_REG32_15));
    REFUSED("a set's key past them", lookup_rule(8, NFT_REG32_15), -ERANGE);
    TAKEN("accept", verdict_rule(NF_ACCEPT));
    REFUSED("accept with more to it", verdict_rule(NF_ACCEPT | 0x10000), -EINVAL);
    REFUSED("a verdict there is not", verdict_rule(-9), -EINVAL);
    TAKEN("sending goes on", (payload_rule(NFT_REG32_00, 0), says(0)));
}

static void verdicts(void) {
    fresh();
    set_make("m", NFT_SET_MAP, 2, NFT_DATA_VERDICT, 0);
    elems_begin(NFT_MSG_NEWSETELEM, "m");
    elem_verdict(ports[0], NF_ACCEPT, NULL);
    elem_verdict(ports[1], NFT_CONTINUE, NULL);
    elems_end();
    dport_lookup("out", "m");
    rule_begin("t", "out");
    verdict(NF_DROP, NULL);
    rule_end();
    TAKEN("a map of accept and continue", batch_send());
    TAKEN("the port that is accepted", says(0));
    REFUSED("the port that goes on, to a drop", says(1), -EPERM);
    REFUSED("the port that is not in the map", says(2), -EPERM);

    fresh();
    plain_chain("empty");
    rule_begin("t", "out");
    verdict(NFT_JUMP, "empty");
    verdict(NF_DROP, NULL);
    rule_end();
    TAKEN("a jump with a drop behind it", batch_send());
    TAKEN("back from the jump is the next rule", says(0));

    fresh();
    plain_chain("empty");
    plain_chain("away");
    jump("out", "away", NFT_JUMP);
    jump("away", "empty", NFT_GOTO);
    jump("away", NULL, NF_DROP);
    TAKEN("a goto with a drop behind it", batch_send());
    TAKEN("nobody comes back from a goto", says(0));
}

static void loops(void) {
    fresh();
    plain_chain("a");
    plain_chain("b");
    jump("out", "a", NFT_JUMP);
    jump("a", "b", NFT_JUMP);
    jump("b", "a", NFT_GOTO);
    ENDLESS("a loop of rules", batch_send());

    // By an element, with the rule that looks it up there already.
    fresh();
    plain_chain("a");
    set_make("m", NFT_SET_MAP, 2, NFT_DATA_VERDICT, 0);
    jump("out", "a", NFT_JUMP);
    dport_lookup("a", "m");
    TAKEN("a chain that looks up a map", batch_send());
    batch_start();
    elems_begin(NFT_MSG_NEWSETELEM, "m");
    elem_verdict(ports[0], NFT_JUMP, "a");
    elems_end();
    ENDLESS("a loop by an element", batch_send());
    TAKEN("and nothing of it is kept", says(0));

    // By the rule, with the element there already.
    fresh();
    plain_chain("a");
    set_make("m", NFT_SET_MAP, 2, NFT_DATA_VERDICT, 0);
    elems_begin(NFT_MSG_NEWSETELEM, "m");
    elem_verdict(ports[0], NFT_JUMP, "a");
    elems_end();
    jump("out", "a", NFT_JUMP);
    TAKEN("a map that leads to a chain", batch_send());
    batch_start();
    dport_lookup("a", "m");
    ENDLESS("a loop by a lookup", batch_send());

    for (int deep = 15; deep <= 16; deep++) {
        char name[8], next[8];
        fresh();
        for (int i = 1; i <= deep; i++) {
            snprintf(name, sizeof(name), "c%d", i);
            plain_chain(name);
        }
        for (int i = 0; i < deep; i++) {
            snprintf(name, sizeof(name), i == 0 ? "out" : "c%d", i);
            snprintf(next, sizeof(next), "c%d", i + 1);
            jump(name, next, NFT_JUMP);
        }
        if (deep == 15)
            TAKEN("fifteen jumps deep", batch_send());
        else
            ENDLESS("sixteen jumps deep", batch_send());
        if (deep == 15)
            TAKEN("and back", says(0));
    }
}

static void many(void) {
    // Each chain goes to the next one ten times.
    fresh();
    char name[8], next[8];
    for (int i = 1; i <= 15; i++) {
        snprintf(name, sizeof(name), "c%d", i);
        plain_chain(name);
    }
    for (int i = 0; i < 15; i++)
        for (int n = 0; n < 10; n++) {
            snprintf(name, sizeof(name), i == 0 ? "out" : "c%d", i);
            snprintf(next, sizeof(next), "c%d", i + 1);
            jump(name, next, NFT_JUMP);
        }
    double from = now();
    REFUSED("a thousand million million jumps", batch_send(), -EMLINK);
    if (show)
        printf(NAME ": %.3f s\n", now() - from);

    // Few enough jumps, and what they come to is long.
    fresh();
    plain_chain("c1");
    plain_chain("c2");
    for (int n = 0; n < 200; n++) {
        jump("out", "c1", NFT_JUMP);
        jump("c1", "c2", NFT_JUMP);
    }
    for (int n = 0; n < 500; n++) {
        rule_begin("t", "c2");
        expr_end(expr("counter"));
        rule_end();
    }
    TAKEN("40000 jumps to 500 rules", batch_send());
    from = now();
    REFUSED("is more than a packet may take", says(0), -EPERM);
    double took = now() - from;
    if (show || took > 5)
        printf(NAME ": %.3f s\n", took);
    failures += took > 5;
}

#define ELEMS 50000
#define EACH 3000

static void key_of(uint32_t i, uint8_t key[4]) {
    i = i * 2654435761u;        // (in no order)
    memcpy(key, &i, 4);
}

static int sets_send(int msg) {
    int err = 0;
    for (uint32_t at = 0; err == 0 && at < ELEMS;) {
        batch_start();
        for (int part = 0; part < 2 && at < ELEMS; part++) {
            elems_begin(msg, "s");
            for (int n = 0; n < EACH && at < ELEMS; n++, at++) {
                uint8_t key[4];
                key_of(at, key);
                elem(key, 4);
            }
            elems_end();
        }
        err = batch_send();
    }
    return err;
}

static void sets(void) {
    fresh();
    set_make("s", 0, 4, 0, 0);
    TAKEN("a set", batch_send());
    double from = now();
    TAKEN("many elements", sets_send(NFT_MSG_NEWSETELEM));
    TAKEN("the same ones again", sets_send(NFT_MSG_NEWSETELEM));
    // Drops what has one of the keys as its mark's place: 127.0.0.1 is put there.
    batch_start();
    elems_begin(NFT_MSG_NEWSETELEM, "s");
    uint8_t lo[4] = {127, 0, 0, 1};
    elem(lo, 4);
    elems_end();
    rule_begin("t", "out");
    load_payload(NFT_PAYLOAD_NETWORK_HEADER, 16, 4);
    lookup("s", NFT_REG_1, -1);
    verdict(NF_DROP, NULL);
    rule_end();
    TAKEN("a rule for them", batch_send());
    REFUSED("one that is in it", says(0), -EPERM);
    TAKEN("they go again", sets_send(NFT_MSG_DELSETELEM));
    REFUSED("the one that stayed", says(0), -EPERM);
    batch_start();
    elems_begin(NFT_MSG_DELSETELEM, "s");
    elem(lo, 4);
    elems_end();
    TAKEN("and that one", batch_send());
    TAKEN("is in it no more", says(0));
    batch_start();
    elems_begin(NFT_MSG_DELSETELEM, "s");
    elem(lo, 4);
    elems_end();
    REFUSED("nor can it go twice", batch_send(), -ENOENT);
    double took = now() - from;
    if (show || took > 20)
        printf(NAME ": %d elements: %.2f s\n", ELEMS, took);
    failures += took > 20;

    // Ranges: 4001 to 4002, and from 5000 on; each has a beginning and an end.
    fresh();
    set_make("r", NFT_SET_INTERVAL, 2, 0, 0);
    elems_begin(NFT_MSG_NEWSETELEM, "r");
    static const struct { uint16_t port; bool end; } marks[] = {{5000, false}, {4003, true}, {4001, false}, {0, true}};
    for (int i = 0; i < 4; i++) {
        uint16_t port = htons(marks[i].port);
        struct nlattr *e = elem_begin(&port, 2);
        if (marks[i].end)
            put_u32(NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
        nest_end(e);
    }
    elems_end();
    rule_begin("t", "out");
    load_payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2);
    lookup("r", NFT_REG_1, -1);
    verdict(NF_DROP, NULL);
    rule_end();
    TAKEN("a set of ranges", batch_send());
    REFUSED("where a range begins", says(0), -EPERM);
    REFUSED("inside it", says(1), -EPERM);
    TAKEN("where it has ended", says(2));
}

// What the chain says its rules are: their handles, and the numbers we gave them.
#define ORDER_MAX 4096
static int told_order(uint64_t *handles, uint32_t *numbers) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER), n = 0;
    batch_len = 0;
    msg_begin(NFT_MSG_GETRULE | NFNL_SUBSYS_NFTABLES << 8, NLM_F_DUMP, NFPROTO_IPV4, 0);
    put_str(NFTA_RULE_TABLE, "t");
    put_str(NFTA_RULE_CHAIN, "out");
    msg_end();
    if (send(fd, batch, batch_len, 0) < 0)
        n = -1;
    static char buf[65536];
    ssize_t got;
    for (bool done = n < 0; !done && (got = recv(fd, buf, sizeof(buf), 0)) > 0;)
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK(h, (unsigned) got); h = NLMSG_NEXT(h, got)) {
            if ((done = h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) || n == ORDER_MAX)
                break;
            const char *at = (char *) NLMSG_DATA(h) + NLMSG_ALIGN(sizeof(struct nfgenmsg)), *end = (char *) h + h->nlmsg_len;
            handles[n] = numbers[n] = 0;
            while (at + sizeof(struct nlattr) <= end) {
                const struct nlattr *a = (const struct nlattr *) at;
                if (a->nla_len < sizeof(*a))
                    break;
                if ((a->nla_type & NLA_TYPE_MASK) == NFTA_RULE_HANDLE)
                    for (int i = 0; i < 8; i++)
                        handles[n] = handles[n] << 8 | (uint8_t) at[NLA_HDRLEN + i];
                if ((a->nla_type & NLA_TYPE_MASK) == NFTA_RULE_USERDATA)
                    memcpy(&numbers[n], at + NLA_HDRLEN, 4);
                at += NLA_ALIGN(a->nla_len);
            }
            n++;
        }
    close(fd);
    return n;
}

static uint32_t dice(uint32_t sides);
static void order(void) {
    static uint64_t handles[ORDER_MAX];
    static uint32_t numbers[ORDER_MAX], want[ORDER_MAX];
    int n = 0, wrong = 0, err = 0;
    uint32_t last = 0;
    fresh();
    for (int round = 0; round < 150 && wrong == 0 && err == 0; round++) {
        if (round != 0)
            batch_start();
        // One by where another is, whose handle was told, and then some at the ends.
        const int kind = n == 0 ? 3 : (int) dice(3), at = n == 0 ? 0 : (int) dice(3) == 0 ? n - 1 : (int) dice((uint32_t) n);
        for (int i = -1; i < 6; i++) {
            const bool by = i < 0;
            if (by && kind == 3)
                continue;
            if (by && kind == 2) {
                msg_begin(NFT_MSG_DELRULE | NFNL_SUBSYS_NFTABLES << 8, NLM_F_ACK, NFPROTO_IPV4, 0);
            } else {
                const bool after = by ? kind == 1 : dice(2);
                msg_begin(NFT_MSG_NEWRULE | NFNL_SUBSYS_NFTABLES << 8, NLM_F_CREATE | NLM_F_ACK | (after ? NLM_F_APPEND : 0), NFPROTO_IPV4, 0);
                const int to = by ? at + after : after ? n : 0;
                memmove(want + to + 1, want + to, (size_t) (n - to) * sizeof(want[0]));
                want[to] = ++last;
                n++;
            }
            put_str(NFTA_RULE_TABLE, "t");
            put_str(NFTA_RULE_CHAIN, "out");
            if (by) {
                uint8_t handle[8];
                for (int b = 0; b < 8; b++)
                    handle[b] = (uint8_t) (handles[at] >> (56 - 8 * b));
                put(kind == 2 ? NFTA_RULE_HANDLE : NFTA_RULE_POSITION, handle, 8);
            }
            if (by && kind == 2) {
                memmove(want + at, want + at + 1, (size_t) (n - at - 1) * sizeof(want[0]));
                n--;
            } else {
                nest_end(nest(NFTA_RULE_EXPRESSIONS));
                put(NFTA_RULE_USERDATA, &last, 4);
            }
            msg_end();
        }
        err = batch_send();
        const int told = told_order(handles, numbers);
        wrong = told != n || memcmp(numbers, want, (size_t) n * sizeof(want[0])) != 0;
    }
    TAKEN("rules at every place", err);
    answer("their order", -wrong, wrong == 0);
}

// Each is for one address there is not, and the last ones to be put are the first.
static void many_others(void) {
    fresh();
    TAKEN("a chain", batch_send());
    int err = 0;
    double from = now();
    for (uint32_t i = 0; i < 60000 && err == 0;) {
        batch_start();
        for (; i < 60000 && batch_len < sizeof(batch) - 1024; ) {
            rule_begin("t", "out");
            batch_msg->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE;
            load_payload(NFT_PAYLOAD_NETWORK_HEADER, 12, 4);
            uint32_t who = htonl(0x0a000000 + i++);
            cmp_eq(&who, 4);
            expr_end(expr("counter"));
            verdict(NF_DROP, NULL);
            rule_end();
        }
        err = batch_send();
    }
    TAKEN("60000 rules for others", err);
    double made = now();
    TAKEN("gets past them", says(0));
    if (show)
        printf(NAME ": %.2f s, and %.4f s to get past\n", made - from, now() - made);
}

static int conntrack_rule(uint32_t revision, size_t len) {
    static const uint8_t info[256];
    fresh();
    rule_begin("t", "out");
    struct nlattr *e = expr("match");
    put_str(NFTA_MATCH_NAME, "conntrack");
    put_u32(NFTA_MATCH_REV, revision);
    put(NFTA_MATCH_INFO, info, len);
    expr_end(e);
    rule_end();
    return batch_send();
}

static void old(void) {
    int err = conntrack_rule(3, 168);
    if (err == -ENOENT) {
        printf(NAME ": no conntrack match here\n");
        return;
    }
    TAKEN("conntrack 3", err);
    REFUSED("conntrack 3, short", conntrack_rule(3, 160), -EINVAL);
    TAKEN("conntrack 2", conntrack_rule(2, 160));
    REFUSED("conntrack 2, short", conntrack_rule(2, 152), -EINVAL);
    TAKEN("conntrack 1", conntrack_rule(1, 152));
    REFUSED("conntrack 1, short", conntrack_rule(1, 144), -EINVAL);
}

// ---- noise

static uint32_t seed = 1;
static uint32_t dice(uint32_t sides) {
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed % sides;
}

static uint32_t number(void) {
    static const uint32_t odd[] = {0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 20, 23, 24, 31, 32, 63, 64, 65, 255, 256, 0x7fffffff, 0x80000000, 0xfffffffb, 0xfffffffd, 0xffffffff};
    return dice(3) == 0 ? odd[dice(sizeof(odd) / sizeof(odd[0]))] : dice(2) ? dice(24) : dice(70);
}

static void some_bytes(int type, uint32_t len) {
    uint8_t bytes[256];
    for (uint32_t i = 0; i < len; i++)
        bytes[i] = dice(3) == 0 ? 0 : (uint8_t) dice(256);
    put(type, bytes, len);
}

// Expressions as they should be, each attribute by a letter from the first type on:
// a register, a length (one for all of an expression), a value that long, a small
// number, a verdict or value, the set, nothing. Now and then one is something else.
static const struct { const char *name, *attrs; } kinds[] = {
    {"bitwise", "rrlvvn"}, {"bitwise", "rrl..nv"}, {"byteorder", "rrnls"}, {"cmp", "rnv"}, {"counter", ""}, {"ct", "rnn"}, {"fib", "rnn"},
    {"immediate", "dc"}, {"limit", ""}, {"log", ""}, {"lookup", "Sr"}, {"lookup", "Srd"}, {"masq", ".r"}, {"match", ""}, {"meta", "rn"},
    {"meta", ".nr"}, {"nat", "nfr.r"}, {"payload", "rnll"}, {"payload", "rnnl"}, {"range", "rnvv"}, {"redir", "r"}, {"reject", ""}, {"target", ""},
};

static void any_expr(void) {
    static const struct { const char *name; int revision, size; } olds[] = {
        {"addrtype", 0, 12}, {"addrtype", 1, 8}, {"comment", 0, 256}, {"conntrack", 1, 152}, {"conntrack", 2, 160}, {"conntrack", 3, 168},
        {"icmp", 0, 4}, {"iprange", 1, 68}, {"mark", 1, 12}, {"multiport", 1, 48}, {"owner", 1, 24}, {"state", 0, 4}, {"tcp", 0, 12}, {"udp", 0, 12},
        {"DNAT", 0, 20}, {"DNAT", 1, 40}, {"DNAT", 2, 48}, {"MARK", 2, 8}, {"MASQUERADE", 0, 20}, {"REDIRECT", 0, 20}, {"SNAT", 1, 40}, {"REJECT", 0, 4},
    };
    const int kind = (int) dice(sizeof(kinds) / sizeof(kinds[0]));
    const char *name = kinds[kind].name, *attrs = kinds[kind].attrs;
    struct nlattr *e = expr(name);
    if (strcmp(name, "match") == 0 || strcmp(name, "target") == 0) {
        const int old = (int) dice(14) + (name[0] == 't' ? 8 : 0);
        put_str(NFTA_MATCH_NAME, olds[old].name);
        put_u32(NFTA_MATCH_REV, dice(12) ? (uint32_t) olds[old].revision : dice(5));
        some_bytes(NFTA_MATCH_INFO, dice(12) ? (uint32_t) olds[old].size : dice(200));
    }
    const uint32_t len = dice(6) ? 1u << dice(5) : number();
    for (int type = 1; attrs[type - 1] != '\0'; type++) {
        struct nlattr *d;
        const char what = dice(40) ? attrs[type - 1] : "rlvnsfdcS."[dice(10)];
        switch (what) {
            case 'r': put_u32(type, dice(2) ? 1 + dice(4) : dice(30) ? 8 + dice(16) : number()); break;
            case 'd': put_u32(type, dice(2) ? 0 : 8 + dice(16)); break;
            case 'l': put_u32(type, len); break;
            case 'n': put_u32(type, dice(20) ? dice(dice(2) ? 3 : 26) : number()); break;
            case 's': put_u32(type, 2u << dice(3)); break;
            case 'f': put_u32(type, NFPROTO_IPV4); break;
            case 'S': put_str(type, "s"); break;
            case 'v':
                d = nest(type);
                some_bytes(NFTA_DATA_VALUE, dice(20) && len <= 64 ? len : dice(70));
                nest_end(d);
                break;
            case 'c':
                d = nest(type);
                if (dice(2))
                    some_bytes(NFTA_DATA_VALUE, dice(65));
                else
                    verdict_put(dice(10) ? 1 - (int32_t) dice(7) : (int32_t) number(), dice(2) ? "a" : "b");
                nest_end(d);
                break;
        }
    }
    expr_end(e);
}

static void noise(int rounds) {
    static const int hooks[] = {NF_INET_LOCAL_OUT, NF_INET_LOCAL_IN, NF_INET_POST_ROUTING};
    int taken = 0, sent = 0;
    for (int round = 0; round < rounds; round++) {
        fresh();
        nft_chain("t", "x", dice(3) ? "filter" : "nat", hooks[dice(3)], (int) dice(3));
        plain_chain("a");
        plain_chain("b");
        const uint32_t key = dice(4) ? 1u << dice(4) : number(), data = dice(2) ? 4 : number();
        const bool to_verdict = dice(2);
        const uint32_t flags = (dice(2) ? NFT_SET_MAP : 0) | (dice(2) ? NFT_SET_INTERVAL : 0);
        set_make("s", flags, key, to_verdict ? NFT_DATA_VERDICT : 0, data);
        sent++;
        if (batch_send() != 0)
            continue;
        taken++;
        for (int part = 0; part < 6; part++) {
            batch_start();
            if (part < 2) {
                elems_begin(part == 0 || dice(2) ? NFT_MSG_NEWSETELEM : NFT_MSG_DELSETELEM, "s");
                for (uint32_t i = 1 + dice(4); i > 0; i--) {
                    uint8_t bytes[64] = {0, (uint8_t) dice(3)};
                    bytes[0] = (uint8_t) dice(3);
                    struct nlattr *e = elem_begin(bytes, dice(30) ? key & 63 : dice(65));
                    const uint32_t is = dice(4) ? 0 : dice(5);
                    if (is != 0)
                        put_u32(NFTA_SET_ELEM_FLAGS, is);
                    if ((flags & NFT_SET_MAP) && !(is & NFT_SET_ELEM_INTERVAL_END)) {
                        struct nlattr *d = nest(NFTA_SET_ELEM_DATA);
                        if (to_verdict)
                            verdict_put(1 - (int32_t) dice(7), dice(2) ? "a" : "b");
                        else
                            some_bytes(NFTA_DATA_VALUE, dice(30) ? data & 63 : dice(65));
                        nest_end(d);
                    }
                    if (dice(8) == 0) {
                        struct nlattr *d = nest(10 /* NFTA_SET_ELEM_KEY_END */);
                        some_bytes(NFTA_DATA_VALUE, key & 63);
                        nest_end(d);
                    }
                    nest_end(e);
                }
                elems_end();
            } else {
                static const char *const chains[] = {"out", "x", "a", "b"};
                rule_begin("t", chains[dice(4)]);
                for (uint32_t n = 1 + dice(5); n > 0; n--)
                    any_expr();
                // Now and then a length is not so.
                if (dice(20) == 0)
                    expr_elem->nla_len = (uint16_t) dice(100);
                rule_end();
            }
            sent++;
            taken += batch_send() == 0;
        }
        for (int i = 0; i < 2; i++) {
            struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(ports[i]), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
            (void) !sendto(sender, "x", 1, MSG_DONTWAIT, (struct sockaddr *) &to, sizeof(to));
        }
        // What was kept is told again.
        for (int what = 0; what < 2 && round % 4 == 0; what++) {
            static char told[65536];
            int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
            batch_len = 0;
            msg_begin((what == 0 ? NFT_MSG_GETRULE : NFT_MSG_GETSETELEM) | NFNL_SUBSYS_NFTABLES << 8, NLM_F_DUMP, NFPROTO_IPV4, 0);
            put_str(1, "t");
            if (what == 1)
                put_str(2, "s");
            msg_end();
            (void) !send(fd, batch, batch_len, 0);
            (void) !recv(fd, told, sizeof(told), MSG_DONTWAIT);
            close(fd);
        }
    }
    if (show)
        printf(NAME ": noise: %d of %d taken\n", taken, sent);
    if (taken < sent / 5 || taken == sent) {
        printf(NAME ": noise: %d of %d taken says little\n", taken, sent);
        failures++;
    }
}

int main(int argc, char **argv) {
    show = argc > 1;
    alarm(show ? 0 : 120);
    bool root = geteuid() == 0;
    int uid = (int) geteuid(), gid = (int) getegid();
    if (unshare(CLONE_NEWNET | (root ? 0 : CLONE_NEWUSER)) < 0) {
        printf(NAME ": SKIP (no network namespace here: %s)\n", strerror(errno));
        return 77;
    }
    if (!root) {
        char map[64];
        write_file("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %d 1", uid);
        write_file("/proc/self/uid_map", map);
        snprintf(map, sizeof(map), "0 %d 1", gid);
        write_file("/proc/self/gid_map", map);
    }
    sender = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    if (ioctl(sender, SIOCSIFFLAGS, &lo) < 0)
        perror("lo");
    for (int i = 0; i < 3; i++) {
        struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(ports[i]), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        receiver[i] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (bind(receiver[i], (struct sockaddr *) &at, sizeof(at)) < 0)
            perror("bind");
    }
    const bool aok = access("/proc/ish", F_OK) == 0;
    if (argc > 2) {
        seed = argc > 3 ? (uint32_t) atoi(argv[3]) : 1;
        noise(atoi(argv[2]));
        return failures != 0;
    }
    none();
    verdicts();
    loops();
    sets();
    order();
    many_others();
    old();
    if (aok) {
        many();
        noise(1500);
        fresh();
        batch_send();
        TAKEN("and after all that", says(2));
    }
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
