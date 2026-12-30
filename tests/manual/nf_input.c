// What the packet filter's `input` rules say holds for all that arrives: by a tun, over
// IPv4 and IPv6, whole, behind options and in fragments; and by the loopback. A rule was
// taken without a word and the port stayed open. And what must come in still does: the
// answer to what was sent, under rules that drop everything else. Every answer is Linux
// 6.12's; run in the machine's own network and in a private one. VERBOSE=1 tells all.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/time.h>
#include <sys/wait.h>
#include "nft_batch.h"

#define TCP 6
#define UDP 17

static int failures, tun = -1;
static const char *where = "";
// (Two of these at once on one Mac have the host's ports between them.)
static int shut, open_, sport = 30000;

static void check(int got, int want, const char *what) {
    if (got != want || getenv("VERBOSE") != NULL)
        printf("%s %s: %s: %s\n", got == want ? "ok  " : "FAIL", where, what, got ? "yes" : "no");
    failures += got != want;
}

// ---- packets, by hand

enum how {PLAIN, OPTIONS, FRAGMENTS, OPTIONS_FRAGMENTS, HOWS};
static const char *const hows[] = {"", ", with options", ", in fragments", ", with options, in fragments"};

static unsigned sum(const uint8_t *p, int n, unsigned s) {
    for (int i = 0; i < n; i++)
        s += i & 1 ? p[i] : p[i] << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return s;
}

static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t) (v >> 8), p[1] = (uint8_t) v; }
static unsigned get16(const uint8_t *p) { return (unsigned) p[0] << 8 | p[1]; }

static void arrive(const uint8_t *p, int n) {
    if (write(tun, p, (size_t) n) != n)
        check(0, 1, "writing to the tun");
}

static void packet(int v6, int proto, int from, int to, enum how how) {
    uint8_t p[200] = {0}, body[100] = {0}, ps[40] = {0}, src[16], dst[16];
    const int n = 40, a = v6 ? 16 : 4, skip = v6 && (how & OPTIONS) ? 8 : 0;
    uint8_t *l4 = body + skip;
    put16(l4, (unsigned) from), put16(l4 + 2, (unsigned) to);
    if (proto == TCP)
        memset(l4 + 20, 1, 20), l4[7] = 1, l4[12] = 0xa0, l4[13] = 2, put16(l4 + 14, 5000);
    else
        put16(l4 + 4, (unsigned) n), memcpy(l4 + 8, "hello", 5);
    inet_pton(v6 ? AF_INET6 : AF_INET, v6 ? "fd00:83::2" : "10.83.0.2", src);
    inet_pton(v6 ? AF_INET6 : AF_INET, v6 ? "fd00:83::1" : "10.83.0.1", dst);
    memcpy(ps, src, (size_t) a), memcpy(ps + a, dst, (size_t) a), ps[2 * a + 1] = (uint8_t) proto, ps[2 * a + 3] = (uint8_t) n;
    put16(l4 + (proto == TCP ? 16 : 6), ~sum(l4, n, sum(ps, 2 * a + 4, 0)) & 0xffff);
    if (skip)
        body[0] = (uint8_t) proto, body[2] = 1, body[3] = 4;     // destination options: PadN
    const int all = n + skip, step = how & FRAGMENTS ? 32 : all;
    for (int at = 0; at < all; at += step) {
        const int len = all - at < step ? all - at : step, more = at + len < all;
        memset(p, 0, sizeof(p));
        if (v6) {
            const int head = how & FRAGMENTS ? 48 : 40;
            const uint8_t next = skip ? 60 : (uint8_t) proto;
            p[0] = 0x60, p[6] = how & FRAGMENTS ? 44 : next, p[7] = 64;
            put16(p + 4, (unsigned) (head - 40 + len));
            memcpy(p + 8, src, 16), memcpy(p + 24, dst, 16);
            if (how & FRAGMENTS)
                p[40] = next, put16(p + 42, (unsigned) (at | more)), put16(p + 46, (unsigned) from);
            memcpy(p + head, body + at, (size_t) len);
            arrive(p, head + len);
        } else {
            const int head = how & OPTIONS ? 24 : 20;
            p[0] = (uint8_t) (0x40 | head / 4), p[8] = 64, p[9] = (uint8_t) proto;
            memset(p + 20, 1, (size_t) (head - 20));
            put16(p + 2, (unsigned) (head + len)), put16(p + 4, (unsigned) from), put16(p + 6, (unsigned) (more << 13 | at / 8));
            memcpy(p + 12, src, 4), memcpy(p + 16, dst, 4);
            put16(p + 10, ~sum(p, head, 0) & 0xffff);
            memcpy(p + head, body + at, (size_t) len);
            arrive(p, head + len);
        }
    }
}

static void ping(int v6) {
    uint8_t p[60] = {0};
    if (v6) {
        p[0] = 0x60, p[5] = 16, p[6] = 58, p[7] = 64, p[40] = 128, put16(p + 44, (unsigned) sport);
        inet_pton(AF_INET6, "fd00:83::2", p + 8), inet_pton(AF_INET6, "fd00:83::1", p + 24);
        put16(p + 42, ~sum(p + 40, 16, sum(p + 8, 32, 16 + 58)) & 0xffff);
    } else {
        p[0] = 0x45, p[3] = 36, p[8] = 64, p[9] = 1, p[20] = 8, put16(p + 24, (unsigned) sport);
        inet_pton(AF_INET, "10.83.0.2", p + 12), inet_pton(AF_INET, "10.83.0.1", p + 16);
        put16(p + 10, ~sum(p, 20, 0) & 0xffff), put16(p + 22, ~sum(p + 20, 16, 0) & 0xffff);
    }
    arrive(p, v6 ? 56 : 36);
}

// What leaves by the tun for the port `to` of the far end: its TCP flags, 1 for a
// datagram, the type of an ICMP message about it, or for an echo's answer 1. -1: nothing.
static int leaves(int v6, int proto, int to, int ms) {
    struct pollfd p = {.fd = tun, .events = POLLIN};
    uint8_t f[2000];
    ssize_t n;
    while (poll(&p, 1, ms) == 1 && (n = read(tun, f, sizeof(f))) > 0) {
        const int h = v6 ? 40 : 20, got = f[v6 ? 6 : 9];
        if (f[0] >> 4 != (v6 ? 6 : 4) || n < h + 8)
            continue;
        if (got == (v6 ? 58 : 1) && f[h] == (v6 ? 129 : 0)) {
            if (proto == got && (int) get16(f + h + 4) == to)
                return 1;
        } else if (got == (v6 ? 58 : 1) && (f[h] == 3 || (v6 && f[h] == 1))) {
            // (The packet it is about is in it, whose port was the sender's.)
            const uint8_t *in = f + h + 8;
            const int skip = v6 ? 40 : (in[0] & 15) * 4;
            if (n >= h + 8 + skip + 4 && (int) get16(in + skip) == to)
                return 256 + f[h];
        } else if (got == proto && (int) get16(f + h + 2) == to) {
            return proto == TCP ? f[h + 13] : 1;
        }
    }
    return -1;
}

// ---- rules

static void ct_related(void) {
    struct nlattr *e = expr("ct");
    put_u32(NFTA_CT_DREG, NFT_REG_1);
    put_u32(NFTA_CT_KEY, NFT_CT_STATE);
    expr_end(e);
    const uint32_t mask = 2 | 4, none = 0;      // established, related
    e = expr("bitwise");
    put_u32(NFTA_BITWISE_SREG, NFT_REG_1);
    put_u32(NFTA_BITWISE_DREG, NFT_REG_1);
    put_u32(NFTA_BITWISE_LEN, 4);
    struct nlattr *d = nest(NFTA_BITWISE_MASK);
    put(NFTA_DATA_VALUE, &mask, 4);
    nest_end(d);
    d = nest(NFTA_BITWISE_XOR);
    put(NFTA_DATA_VALUE, &none, 4);
    nest_end(d);
    expr_end(e);
    e = expr("cmp");
    put_u32(NFTA_CMP_SREG, NFT_REG_1);
    put_u32(NFTA_CMP_OP, NFT_CMP_NEQ);
    d = nest(NFTA_CMP_DATA);
    put(NFTA_DATA_VALUE, &none, 4);
    nest_end(d);
    expr_end(e);
}

static void reject(void) {
    struct nlattr *e = expr("reject");
    put_u32(NFTA_REJECT_TYPE, NFT_REJECT_ICMPX_UNREACH);
    const uint8_t code = NFT_REJECT_ICMPX_PORT_UNREACH;
    put(NFTA_REJECT_ICMP_CODE, &code, 1);
    expr_end(e);
}

static void to_port(int port) {
    const uint16_t be = htons((uint16_t) port);
    load_payload(NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2);
    cmp_eq(&be, 2);
}

enum rules {NONE, DROP, REJECT, ONLY};
static void rules(enum rules what) {
    batch_start();
    nft_table(NFT_MSG_DELTABLE, "nf_input");
    (void) batch_send();
    if (what == NONE)
        return;
    batch_start();
    nft_table(NFT_MSG_NEWTABLE, "nf_input");
    nft_chain("nf_input", "in", "filter", NF_INET_LOCAL_IN, 0);
    if (what == ONLY) {
        rule_begin("nf_input", "in"), ct_related(), verdict(NF_ACCEPT, NULL), rule_end();
        rule_begin("nf_input", "in"), to_port(open_), verdict(NF_ACCEPT, NULL), rule_end();
        rule_begin("nf_input", "in"), verdict(NF_DROP, NULL), rule_end();
    } else {
        rule_begin("nf_input", "in"), to_port(shut);
        if (what == REJECT)
            reject();
        else
            verdict(NF_DROP, NULL);
        rule_end();
    }
    const int err = batch_send();
    if (err != 0) {
        printf("FAIL %s: the rules: %s\n", where, strerror(-err));
        failures++;
    }
}

// ---- sockets

static int udp_at(int port) {
    struct sockaddr_in6 in = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t) port)};
    int s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (bind(s, (struct sockaddr *) &in, sizeof(in)) < 0)
        check(0, 1, "binding a UDP port");
    return s;
}

static int tcp_at(int port) {
    struct sockaddr_in6 in = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t) port)};
    int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(s, (struct sockaddr *) &in, sizeof(in)) < 0 || listen(s, 64) < 0)
        check(0, 1, "listening");
    return s;
}

static int hears(int s, int ms) {
    char text[64];
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms) == 1 && recv(s, text, sizeof(text), MSG_DONTWAIT) > 0;
}

static struct sockaddr_in at(const char *addr, int port) {
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
    inet_pton(AF_INET, addr, &in.sin_addr);
    return in;
}

// (Dropped ones are given up here at once, and by Linux in its time.)
static int connects(int port, int *error) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in in = at("127.0.0.1", port);
    int err = connect(s, (struct sockaddr *) &in, sizeof(in)) < 0 ? errno : 0;
    struct pollfd p = {.fd = s, .events = POLLOUT};
    if (err == EINPROGRESS) {
        socklen_t len = sizeof(err);
        if (poll(&p, 1, 300) != 1)
            err = ETIMEDOUT;
        else
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len);
    }
    close(s);
    if (error != NULL)
        *error = err;
    return err == 0;
}

// ---- what comes in

static void table(int u_shut, int u_open, int shut_in, const char *under) {
    char what[160];
    for (int v6 = 0; v6 < 2; v6++) {
        for (int proto = TCP; proto <= UDP; proto += UDP - TCP) {
            for (enum how how = PLAIN; how < HOWS; how++) {
                // (AOK's lwIP puts no such packet together: it is not heard, rules or none.)
                if (!v6 && how == OPTIONS_FRAGMENTS)
                    continue;
                for (int o = 0; o < 2; o++) {
                    const int want = o || shut_in;
                    packet(v6, proto, ++sport, o ? open_ : shut, how);
                    const int got = proto == UDP ? hears(o ? u_open : u_shut, want ? 2000 : 30) :
                        leaves(v6, TCP, sport, want ? 2000 : 30) == 0x12;
                    snprintf(what, sizeof(what), "%s: IPv%d %s to the %s port%s", under, v6 ? 6 : 4, proto == TCP ? "TCP" : "UDP", o ? "open" : "shut", hows[how]);
                    check(got, want, what);
                }
            }
        }
    }
    snprintf(what, sizeof(what), "%s: TCP by the loopback to the shut port", under);
    check(connects(shut, NULL), shut_in, what);
    snprintf(what, sizeof(what), "%s: TCP by the loopback to the open port", under);
    check(connects(open_, NULL), 1, what);
}

static void datagrams_by_loopback(int u_shut, int u_open, int shut_in, const char *under) {
    char what[160], text[16];
    int client = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in to = at("127.0.0.1", shut);
    sendto(client, "ask", 3, 0, (struct sockaddr *) &to, sizeof(to));
    snprintf(what, sizeof(what), "%s: UDP by the loopback to the shut port", under);
    check(hears(u_shut, shut_in ? 2000 : 30), shut_in, what);
    to = at("127.0.0.1", open_);
    sendto(client, "ask", 3, 0, (struct sockaddr *) &to, sizeof(to));
    struct sockaddr_in6 from;
    socklen_t len = sizeof(from);
    struct pollfd p = {.fd = u_open, .events = POLLIN};
    snprintf(what, sizeof(what), "%s: UDP by the loopback to the open port", under);
    const int asked = poll(&p, 1, 2000) == 1 && recvfrom(u_open, text, sizeof(text), MSG_DONTWAIT, (struct sockaddr *) &from, &len) == 3;
    check(asked, 1, what);
    if (asked)
        sendto(u_open, "answer", 6, 0, (struct sockaddr *) &from, len);
    snprintf(what, sizeof(what), "%s: its answer", under);
    check(hears(client, 2000), 1, what);
    // One that waits in recv() is not woken by what is dropped, nor given it.
    struct timeval soon = {.tv_usec = 60000};
    setsockopt(u_shut, SOL_SOCKET, SO_RCVTIMEO, &soon, sizeof(soon));
    to = at("127.0.0.1", shut);
    sendto(client, "ask", 3, 0, (struct sockaddr *) &to, sizeof(to));
    snprintf(what, sizeof(what), "%s: and for one that waits in recv()", under);
    check(recv(u_shut, text, sizeof(text), 0) == 3, shut_in, what);
    close(client);
}

// Asked by a program here, by sendto() and connected: the answer is let in, and what
// nobody asked for is not.
static void answers(void) {
    for (int connected = 0; connected < 2; connected++) {
        struct sockaddr_in to = at("10.83.0.2", 5353), own;
        socklen_t len = sizeof(own);
        int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (connected) {
            connect(s, (struct sockaddr *) &to, sizeof(to));
            send(s, "ask", 3, 0);
        } else {
            sendto(s, "ask", 3, 0, (struct sockaddr *) &to, sizeof(to));
        }
        getsockname(s, (struct sockaddr *) &own, &len);
        const int port = ntohs(own.sin_port);
        check(leaves(0, UDP, 5353, 2000) == 1, 1, "only: a question goes out");
        packet(0, UDP, 5354, port, PLAIN);
        check(hears(s, 30), 0, "only: what another port sends");
        packet(0, UDP, 5353, port, PLAIN);
        check(hears(s, 2000), 1, connected ? "only: the answer, connected" : "only: the answer");
        close(s);
    }
}

static int link_up(const char *name) {
    struct ifreq ifr = {0}, lo = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    struct {
        struct in6_addr addr;
        uint32_t prefix;
        int index;
    } six = {.prefix = 64};         // struct in6_ifreq
    struct sockaddr_in in = at("10.83.0.1", 0);
    int s = socket(AF_INET, SOCK_DGRAM, 0), s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    (void) ioctl(s, SIOCSIFFLAGS, &lo);     // (a private network's; the machine's is up)
    strcpy(ifr.ifr_name, name);
    memcpy(&ifr.ifr_addr, &in, sizeof(in));
    int ok = ioctl(s, SIOCSIFADDR, &ifr) == 0;
    in = at("255.255.255.0", 0);
    memcpy(&ifr.ifr_netmask, &in, sizeof(in));
    ok = ok && ioctl(s, SIOCSIFNETMASK, &ifr) == 0;
    ifr.ifr_flags = IFF_UP | IFF_RUNNING;
    ok = ok && ioctl(s, SIOCSIFFLAGS, &ifr) == 0 && ioctl(s, SIOCGIFINDEX, &ifr) == 0;
    six.index = ifr.ifr_ifindex;
    inet_pton(AF_INET6, "fd00:83::1", &six.addr);
    ok = ok && ioctl(s6, SIOCSIFADDR, &six) == 0;
    close(s), close(s6);
    return ok;
}

// One that waits in recv() already, or in read(), when the rule comes.
static void waits(int u_shut) {
    struct timeval soon = {.tv_usec = 400000};
    setsockopt(u_shut, SOL_SOCKET, SO_RCVTIMEO, &soon, sizeof(soon));
    for (int reads = 0; reads < 2; reads++) {
        pid_t child = fork();
        if (child == 0) {
            char text[16];
            _exit((reads ? read(u_shut, text, sizeof(text)) : recv(u_shut, text, sizeof(text), 0)) == 3);
        }
        usleep(100000);
        rules(DROP);
        int client = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), status = 0;
        struct sockaddr_in to = at("127.0.0.1", shut);
        sendto(client, "ask", 3, 0, (struct sockaddr *) &to, sizeof(to));
        waitpid(child, &status, 0);
        check(WIFEXITED(status) && WEXITSTATUS(status) == 0, 1, reads ? "drop: nothing for one in read() already" : "drop: nothing for one in recv() already");
        close(client);
        rules(NONE);
    }
}

static void all(int own) {
    char name[2][32] = {"private network", "own network"};
    static char text[32];
    where = strcpy(text, name[own]);
    struct ifreq ifr = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    strcpy(ifr.ifr_name, "nfin%d");
    tun = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (tun < 0 || ioctl(tun, TUNSETIFF, &ifr) < 0) {
        printf("nf_input: SKIP: no tun here: %s\n", strerror(errno));
        exit(failures ? 1 : 77);
    }
    if (!link_up(ifr.ifr_name)) {
        check(0, 1, "setting the link up");
        return;
    }
    // (An IPv6 address is to be had when nobody else has said it is theirs.)
    usleep(200000);
    int u_shut = udp_at(shut), u_open = udp_at(open_), t_shut = tcp_at(shut), t_open = tcp_at(open_);

    table(u_shut, u_open, 1, "no rules");
    datagrams_by_loopback(u_shut, u_open, 1, "no rules");
    waits(u_shut);
    rules(DROP);
    table(u_shut, u_open, 0, "drop");
    datagrams_by_loopback(u_shut, u_open, 0, "drop");
    ping(0);
    check(leaves(0, 1, sport, 2000) == 1, 1, "drop: a ping");

    rules(REJECT);
    int err;
    for (int v6 = 0; v6 < 2; v6++) {
        for (int proto = TCP; proto <= UDP; proto += UDP - TCP) {
            packet(v6, proto, ++sport, shut, PLAIN);
            // (An ICMP message says so of either, and of TCP a reset does as well.)
            const int says = leaves(v6, proto, sport, 2000);
            check(says >= 256 || (proto == TCP && says != -1 && (says & 4) != 0), 1, v6 ? "reject: it says so, IPv6" : "reject: it says so");
        }
    }
    check(connects(shut, &err) == 0 && err == ECONNREFUSED, 1, "reject: ECONNREFUSED by the loopback");

    rules(ONLY);
    table(u_shut, u_open, 0, "only");
    datagrams_by_loopback(u_shut, u_open, 0, "only");
    answers();
    for (int v6 = 0; v6 < 2; v6++) {
        ping(v6);
        check(leaves(v6, v6 ? 58 : 1, sport, 60) == 1, 0, v6 ? "only: a ping, IPv6" : "only: a ping");
    }
    packet(0, TCP, ++sport, 9, PLAIN);
    check(leaves(0, TCP, sport, 30) != -1, 0, "only: a word about a port nobody has");

    rules(NONE);
    table(u_shut, u_open, 1, "no rules again");
    close(u_shut), close(u_open), close(t_shut), close(t_open), close(tun);
}

static int run(void) {
    alarm(100);
    uint16_t r;
    if (getrandom(&r, sizeof(r), 0) != sizeof(r))
        r = (uint16_t) getpid();
    shut = 20000 + r % 9000, open_ = shut + 1;
    all(1);
    if (unshare(CLONE_NEWNET) == 0)
        all(0);
    else
        printf("(no private network here: %s)\n", strerror(errno));
    printf(failures ? "nf_input: FAIL failures=%d\n" : "nf_input: PASS\n", failures);
    return failures != 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    nft_family = NFPROTO_INET;
    // (However it ends, the machine is not left with rules that shut everybody out.)
    const pid_t child = fork();
    if (child == 0)
        exit(run());
    int status = 0;
    waitpid(child, &status, 0);
    where = "own network";
    rules(NONE);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    printf("nf_input: FAIL: ended by signal %d\n", WTERMSIG(status));
    return 1;
}
