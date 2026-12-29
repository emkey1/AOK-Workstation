// TCP and UDP through a tun: what a program's sockets say and do when the far
// end is another program that reads and writes the packets. That one is played
// here by hand: each segment the kernel sends is looked at, and answered.
//
// In a network namespace of its own, and then in the one it was started in, where
// AOK's sockets are the host's and a tun is something beside them. Every answer is
// Linux 6.12's.
//
// There, each packet has a virtio header before it as well, as WireGuard's program
// asks for: it may leave a checksum to the kernel, and hand it many segments in one.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FIN 1
#define SYN 2
#define RST 4
#define ACK 16
#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif

#ifndef TUN_F_CSUM
#define TUN_F_CSUM 1
#endif

struct virtio { uint8_t flags, type; uint16_t header, size, start, offset; };
static int vnet;                // the length of that header, or 0
static struct virtio offload;   // what the next packet's says

static int bad, tun, v6;
static const char *part = "", *where = "";
#define NAME "tun_tcp"
#define CHECK(what, got, want) do { \
    long g_ = (long) (got), w_ = (long) (want); \
    if (g_ != w_) { bad++; printf("%s: %s%s%s: %s: got %ld (%#lx), want %ld (%#lx)\n", NAME, where, part, v6 ? " (IPv6)" : "", what, g_, g_, w_, w_); } \
} while (0)
#define ERR(call) ((call) < 0 ? -errno : 0)

// ---- the far end ----------------------------------------------------------------

struct seg {
    int proto, flags;
    unsigned sport, dport;
    uint32_t seq, ack;
    unsigned window, scale, mss;
    int len;
    uint8_t *data;
};
static uint8_t in[70000], out[70000];
static uint8_t here[16], far[16];       // the namespace's address and the far end's

static uint32_t sum(const uint8_t *p, int n, uint32_t s) {
    for (int i = 0; i < n; i++)
        s += i & 1 ? p[i] : (uint32_t) p[i] << 8;
    return s;
}
static uint16_t fold(uint32_t s) {
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t) ~s;
}
static uint32_t get32(const uint8_t *p) { return (uint32_t) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void put16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }

// The next segment or datagram that is for us, within `ms`.
static int hear(struct seg *s, int ms) {
    struct timespec t0, t;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &t);
        int left = ms - (int) ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000);
        struct pollfd p = {.fd = tun, .events = POLLIN};
        if (left < 0 || poll(&p, 1, left) <= 0)
            return 0;
        struct virtio h_;
        struct iovec v[2] = {{&h_, vnet}, {in, sizeof(in)}};
        int n = readv(tun, v, 2) - vnet;
        if (n < 20 || (in[0] >> 4 == 6) != v6)
            continue;
        int h = v6 ? 40 : (in[0] & 15) * 4, al = v6 ? 16 : 4;
        const uint8_t *src = in + (v6 ? 8 : 12), *dst = src + al;
        memset(s, 0, sizeof(*s));
        s->proto = v6 ? in[6] : in[9];
        if ((s->proto != 6 && s->proto != 17) || memcmp(dst, far, al) || memcmp(src, here, al))
            continue;
        if (!v6 && fold(sum(in, h, 0)) != 0)
            printf("%s: a bad header checksum\n", NAME), bad++;
        uint8_t *t4 = in + h;
        int tl = n - h;
        if (fold(sum(t4, tl, sum(src, al * 2, 0) + s->proto + tl)) != 0)
            printf("%s: a bad checksum\n", NAME), bad++;
        s->sport = t4[0] << 8 | t4[1];
        s->dport = t4[2] << 8 | t4[3];
        int hl = 8;
        if (s->proto == 6) {
            hl = (t4[12] >> 4) * 4;
            s->seq = get32(t4 + 4);
            s->ack = get32(t4 + 8);
            s->flags = t4[13] & 0x17;
            s->window = t4[14] << 8 | t4[15];
            for (int o = 20; o < hl && t4[o] != 0;) {
                if (t4[o] == 1) { o++; continue; }
                if (t4[o] == 2) s->mss = t4[o + 2] << 8 | t4[o + 3];
                if (t4[o] == 3) s->scale = t4[o + 2];
                if (t4[o + 1] < 2) break;
                o += t4[o + 1];
            }
        }
        s->len = tl - hl;
        s->data = t4 + hl;
        return 1;
    }
}

// The next TCP segment with just these flags: what is left of an earlier
// connection is passed over.
static int hear_flags(struct seg *s, int flags, int ms) {
    while (hear(s, ms))
        if (s->proto == 6 && s->flags == flags)
            return 1;
    return 0;
}

static int hear_dgram(struct seg *s) {
    while (hear(s, 2000))
        if (s->proto == 17)
            return 1;
    return 0;
}

static void send_ip(int proto, int len) {   // the payload is in place
    int h = v6 ? 40 : 20;
    memset(out, 0, h);
    if (v6) {
        out[0] = 0x60;
        put16(out + 4, len);
        out[6] = proto;
        out[7] = 64;
        memcpy(out + 8, far, 16);
        memcpy(out + 24, here, 16);
    } else {
        static int id;
        out[0] = 0x45;
        put16(out + 2, h + len);
        put16(out + 4, ++id);
        out[8] = 64;
        out[9] = proto;
        memcpy(out + 12, far, 4);
        memcpy(out + 16, here, 4);
        put16(out + 10, fold(sum(out, h, 0)));
    }
    struct iovec v[2] = {{&offload, vnet}, {out, h + len}};
    if (writev(tun, v, 2) != vnet + h + len)
        printf("%s: write of a packet: %s\n", NAME, strerror(errno)), bad++;
}
static void say(unsigned sport, unsigned dport, int flags, uint32_t seq, uint32_t ack, const void *data, int len) {
    uint8_t *t = out + (v6 ? 40 : 20);
    int hl = flags & SYN ? 28 : 20;
    memset(t, 0, hl);
    put16(t, sport); put16(t + 2, dport);
    put32(t + 4, seq); put32(t + 8, ack);
    t[12] = (hl / 4) << 4;
    t[13] = flags;
    put16(t + 14, 60000);
    if (flags & SYN) {
        t[20] = 2; t[21] = 4; put16(t + 22, 1400);
        t[24] = 1; t[25] = 3; t[26] = 3; t[27] = 5;     // window scale: 32
    }
    if (len)
        memcpy(t + hl, data, len);
    int al = v6 ? 16 : 4;
    put16(t + 16, fold(sum(t, hl + len, sum(far, al, sum(here, al, 0)) + 6 + hl + len)));
    send_ip(6, hl + len);
}
// An ICMP error about the packet last heard: `code` is IPv4's, or IPv6's.
static void unreachable(int code) {
    uint8_t *t = out + (v6 ? 40 : 20);
    int n = (v6 ? 40 : 20) + 8, al = v6 ? 16 : 4;
    memset(t, 0, 8);
    t[0] = v6 ? 1 : 3;
    t[1] = code;
    memcpy(t + 8, in, n);
    put16(t + 2, fold(sum(t, 8 + n, v6 ? sum(far, al, sum(here, al, 0)) + 58 + 8 + n : 0)));
    send_ip(v6 ? 58 : 1, 8 + n);
}

// ---- the sockets --------------------------------------------------------------------

static socklen_t name(struct sockaddr_storage *a, const uint8_t *addr, int port) {
    memset(a, 0, sizeof(*a));
    if (v6) {
        struct sockaddr_in6 *s = (void *) a;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(port);
        memcpy(&s->sin6_addr, addr, 16);
        return sizeof(*s);
    }
    struct sockaddr_in *s = (void *) a;
    s->sin_family = AF_INET;
    s->sin_port = htons(port);
    memcpy(&s->sin_addr, addr, 4);
    return sizeof(*s);
}
static int port_of(struct sockaddr_storage *a) { return ntohs(((struct sockaddr_in *) a)->sin_port); }
static int is(struct sockaddr_storage *a, const uint8_t *addr) {
    return v6 ? memcmp(&((struct sockaddr_in6 *) a)->sin6_addr, addr, 16) == 0 : memcmp(&((struct sockaddr_in *) a)->sin_addr, addr, 4) == 0;
}
static int sock(int type) { return socket(v6 ? AF_INET6 : AF_INET, type, 0); }
static int dial(int s, int port) {
    struct sockaddr_storage a;
    socklen_t l = name(&a, far, port);
    return ERR(connect(s, (void *) &a, l));
}
static int events(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN | POLLOUT | POLLRDHUP | POLLPRI};
    poll(&p, 1, ms);
    return p.revents;
}
// (AOK's sockets there hear a moment after the write of the packet has returned.)
static void readable(int s) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    poll(&p, 1, 2000);
}
static int so_error(int s) {
    int e = -1;
    socklen_t l = sizeof(e);
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l);
    return e;
}
static long get(int s, char *b, int n, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    poll(&p, 1, ms);
    long r = recv(s, b, n, MSG_DONTWAIT);
    return r < 0 ? -errno : r;
}

struct end { int fd; unsigned port, dport; uint32_t seq, ack; unsigned scale, window; };
#define PORT 7777

// A connection from here to there, made.
static struct end made(int type) {
    struct end e = {.dport = PORT, .seq = 0x10000000};
    struct seg s;
    e.fd = sock(SOCK_STREAM | type);
    CHECK("connect", dial(e.fd, PORT), -EINPROGRESS);
    CHECK("a SYN", hear_flags(&s, SYN, 2000) && s.dport == PORT, 1);
    e.port = s.sport;
    e.scale = s.scale;
    e.ack = s.seq + 1;
    say(PORT, e.port, SYN | ACK, e.seq++, e.ack, NULL, 0);
    CHECK("the ACK", hear_flags(&s, ACK, 2000) && s.ack == e.seq, 1);
    e.window = s.window << e.scale;
    CHECK("poll, connected", events(e.fd, 2000), POLLOUT);
    return e;
}
static void tell(struct end *e, int flags, const char *text) {
    int n = text ? (int) strlen(text) : 0;
    say(e->dport, e->port, flags | ACK, e->seq, e->ack, text, n);
    e->seq += n + !!(flags & FIN);
}
// Many segments in one, and the sum of but the addresses.
static void tell_much(struct end *e, const char *data, int n) {
    uint8_t *t = out + (v6 ? 40 : 20);
    int al = v6 ? 16 : 4;
    memset(t, 0, 20);
    put16(t, e->dport); put16(t + 2, e->port);
    put32(t + 4, e->seq); put32(t + 8, e->ack);
    t[12] = 5 << 4;
    t[13] = ACK;
    put16(t + 14, 60000);
    memcpy(t + 20, data, n);
    put16(t + 16, (uint16_t) ~fold(sum(far, al, sum(here, al, 0)) + 6 + 20 + n));
    offload = (struct virtio) {.flags = 1, .type = v6 ? 4 : 1, .header = (v6 ? 40 : 20) + 20, .size = 1400,
        .start = v6 ? 40 : 20, .offset = 16};
    send_ip(6, 20 + n);
    memset(&offload, 0, sizeof(offload));
    e->seq += n;
}
// What comes next that is not a bare acknowledgement: its flags, or -1.
static int next(struct end *e, struct seg *s, int ms) {
    while (hear(s, ms)) {
        if (s->proto != 6 || s->sport != e->port)
            continue;
        if (s->flags == ACK && s->len == 0)
            continue;
        if (s->seq == e->ack)
            e->ack += s->len + !!(s->flags & FIN);
        return s->flags;
    }
    return -1;
}

static void *later(void *arg) {
    int kind = *(int *) arg;
    struct seg s;
    if (!hear_flags(&s, SYN, 3000))
        return NULL;
    usleep(50000);
    if (kind == 0)
        say(PORT, s.sport, SYN | ACK, 1, s.seq + 1, NULL, 0);
    else if (kind == 1)
        say(PORT, s.sport, RST | ACK, 0, s.seq + 1, NULL, 0);
    else
        unreachable(v6 ? 3 : 1);
    return NULL;
}

static void tests(void) {
    struct seg s;
    struct sockaddr_storage a;
    socklen_t l;
    char b[4096];
    int slow = 0;

    part = "refused";
    int fd = sock(SOCK_STREAM | SOCK_NONBLOCK);
    CHECK("poll, new", events(fd, 0), POLLOUT | POLLHUP);
    CHECK("connect", dial(fd, PORT), -EINPROGRESS);
    CHECK("a SYN", hear_flags(&s, SYN, 2000), 1);
    CHECK("poll, connecting", events(fd, 0), 0);
    CHECK("connect again", dial(fd, PORT), -EALREADY);
    l = sizeof(a);
    CHECK("getpeername", ERR(getpeername(fd, (void *) &a, &l)), -ENOTCONN);
    l = sizeof(a);
    getsockname(fd, (void *) &a, &l);
    CHECK("getsockname", is(&a, here) && port_of(&a) == (int) s.sport, 1);
    say(PORT, s.sport, RST | ACK, 0, s.seq + 1, NULL, 0);
    CHECK("poll", events(fd, 2000), POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP);
    CHECK("SO_ERROR", so_error(fd), ECONNREFUSED);
    CHECK("SO_ERROR again", so_error(fd), 0);
    CHECK("poll after", events(fd, 0), POLLIN | POLLOUT | POLLHUP | POLLRDHUP);
    CHECK("connect after", dial(fd, PORT), -ECONNABORTED);
    CHECK("connect after that", dial(fd, PORT), -EINPROGRESS);
    CHECK("a SYN again", hear_flags(&s, SYN, 2000), 1);
    say(PORT, s.sport, RST | ACK, 0, s.seq + 1, NULL, 0);
    events(fd, 2000);
    CHECK("connect says it", dial(fd, PORT), -ECONNREFUSED);
    close(fd);

    part = "talk";
    struct end e = made(SOCK_NONBLOCK);
    CHECK("SO_ERROR", so_error(e.fd), 0);
    CHECK("connect again", dial(e.fd, PORT), 0);
    CHECK("and again", dial(e.fd, PORT), -EISCONN);
    l = sizeof(a);
    CHECK("getpeername", ERR(getpeername(e.fd, (void *) &a, &l)), 0);
    CHECK("the peer", is(&a, far) && port_of(&a) == PORT, 1);
    CHECK("recv, nothing", recv(e.fd, b, 1, 0) < 0 ? -errno : 0, -EAGAIN);
    CHECK("send", send(e.fd, "hello", 5, 0), 5);
    CHECK("heard", next(&e, &s, 2000) == ACK && s.len == 5 && !memcmp(s.data, "hello", 5), 1);
    tell(&e, 0, "world!");
    CHECK("recv", get(e.fd, b, sizeof(b), 2000) == 6 && !memcmp(b, "world!", 6), 1);
    CHECK("poll", events(e.fd, 0), POLLOUT);
    // The far end finishes; this one goes on, and then does too.
    tell(&e, FIN, "bye");
    CHECK("recv, the last", get(e.fd, b, sizeof(b), 2000), 3);
    usleep(50000);
    CHECK("poll, finished", events(e.fd, 2000), POLLIN | POLLOUT | POLLRDHUP);
    CHECK("recv, the end", get(e.fd, b, sizeof(b), 2000), 0);
    CHECK("send all the same", send(e.fd, "more", 4, 0), 4);
    CHECK("heard all the same", next(&e, &s, 2000) == ACK && s.len == 4, 1);
    tell(&e, 0, NULL);
    close(e.fd);
    CHECK("a FIN", next(&e, &s, 2000) & FIN, FIN);
    tell(&e, 0, NULL);

    // Two small ones: the second waits for the first to be acknowledged, and no
    // longer than that.
    part = "two small writes";
    e = made(SOCK_NONBLOCK);
    for (int i = 0; i < 5; i++) {
        struct timespec t0, t1;
        CHECK("send", send(e.fd, "one", 3, 0), 3);
        CHECK("heard", next(&e, &s, 2000) == ACK && s.len == 3, 1);
        CHECK("send", send(e.fd, "two", 3, 0), 3);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        tell(&e, 0, NULL);
        CHECK("heard", next(&e, &s, 2000) == ACK && s.len == 3, 1);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        if (getenv("TIMES")) printf("%ld ms\n", ms);
        slow += ms >= 30;
        tell(&e, 0, NULL);
    }
    CHECK("slow", slow > 2, 0);
    tell(&e, RST, NULL);
    close(e.fd);

    part = "shutdown";
    e = made(SOCK_NONBLOCK);
    CHECK("send", send(e.fd, "ask", 3, 0), 3);
    CHECK("shutdown", ERR(shutdown(e.fd, SHUT_WR)), 0);
    int got = 0, fin = 0;
    while (!fin && next(&e, &s, 2000) >= 0)
        got += s.len, fin = s.flags & FIN;
    CHECK("all of it, and a FIN", got == 3 && fin, 1);
    CHECK("poll", events(e.fd, 0), POLLOUT);
    tell(&e, 0, "answer");
    CHECK("recv", get(e.fd, b, sizeof(b), 2000), 6);
    CHECK("send", send(e.fd, "x", 1, MSG_NOSIGNAL) < 0 ? -errno : 0, -EPIPE);
    tell(&e, FIN, NULL);
    CHECK("recv, the end", get(e.fd, b, sizeof(b), 2000), 0);
    usleep(50000);
    CHECK("poll, both finished", events(e.fd, 2000), POLLIN | POLLOUT | POLLHUP | POLLRDHUP);
    close(e.fd);

    part = "reset";
    e = made(SOCK_NONBLOCK);
    tell(&e, 0, "last words");
    readable(e.fd);
    CHECK("they come", events(e.fd, 2000), POLLIN | POLLOUT);
    tell(&e, RST, NULL);
    usleep(50000);
    CHECK("poll", events(e.fd, 2000), POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP);
    CHECK("recv, what came before", get(e.fd, b, sizeof(b), 2000), 10);
    CHECK("recv", get(e.fd, b, sizeof(b), 2000), -ECONNRESET);
    CHECK("recv again", get(e.fd, b, sizeof(b), 2000), 0);
    CHECK("send", send(e.fd, "x", 1, MSG_NOSIGNAL) < 0 ? -errno : 0, -EPIPE);
    CHECK("poll after", events(e.fd, 0), POLLIN | POLLOUT | POLLHUP | POLLRDHUP);
    l = sizeof(a);
    CHECK("getpeername", ERR(getpeername(e.fd, (void *) &a, &l)), -ENOTCONN);
    close(e.fd);

    part = "closed unread";
    e = made(SOCK_NONBLOCK);
    tell(&e, 0, "unread");
    events(e.fd, 2000);
    usleep(20000);
    close(e.fd);
    CHECK("a reset", next(&e, &s, 2000) & RST, RST);

    part = "closed";
    e = made(SOCK_NONBLOCK);
    close(e.fd);
    CHECK("a FIN", next(&e, &s, 2000) & (FIN | RST), FIN);
    tell(&e, 0, "too late");
    CHECK("a reset", next(&e, &s, 2000) & RST, RST);

    part = "blocking";
    for (int kind = 0; kind < 3; kind++) {
        pthread_t t;
        fd = sock(SOCK_STREAM);
        pthread_create(&t, NULL, later, &kind);
        CHECK(kind == 0 ? "connect" : kind == 1 ? "refused" : "unreachable", dial(fd, PORT),
              kind == 0 ? 0 : kind == 1 ? -ECONNREFUSED : -EHOSTUNREACH);
        pthread_join(t, NULL);
        close(fd);
    }
    fd = sock(SOCK_STREAM);
    struct timeval tv = {.tv_usec = 200000};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    CHECK("SO_SNDTIMEO", dial(fd, PORT), -EINPROGRESS);
    close(fd);
    while (hear(&s, 50))
        ;

    part = "listen";
    int ls = sock(SOCK_STREAM | SOCK_NONBLOCK);
    l = name(&a, v6 ? (uint8_t *) &in6addr_any : (uint8_t *) "\0\0\0\0", 880);
    // (On the machine's own network the port is the host's, which another guest
    // that runs this may have just now.)
    int bound = ERR(bind(ls, (void *) &a, l));
    for (int tries = 0; bound == -EADDRINUSE && tries < 200; tries++) {
        usleep(50000);
        bound = ERR(bind(ls, (void *) &a, l));
    }
    CHECK("bind", bound, 0);
    say(5555, 880, SYN, 0x20000000, 0, NULL, 0);
    CHECK("nobody listens yet", hear_flags(&s, RST | ACK, 2000) && s.ack == 0x20000001, 1);
    CHECK("listen", ERR(listen(ls, 5)), 0);
    CHECK("poll", events(ls, 0), 0);
    say(5555, 880, SYN, 0x20000000, 0, NULL, 0);
    CHECK("SYN and ACK", hear_flags(&s, SYN | ACK, 2000) && s.ack == 0x20000001 && s.dport == 5555, 1);
    e = (struct end) {.dport = 5555, .port = 880, .seq = 0x20000001, .ack = s.seq + 1};
    tell(&e, 0, NULL);
    tell(&e, 0, "request");
    CHECK("poll, one waits", events(ls, 2000), POLLIN);
    l = sizeof(a);
    e.fd = accept(ls, (void *) &a, &l);
    CHECK("accept", e.fd >= 0 && is(&a, far) && port_of(&a) == 5555, 1);
    l = sizeof(a);
    getsockname(e.fd, (void *) &a, &l);
    CHECK("getsockname", is(&a, here) && port_of(&a) == 880, 1);
    l = sizeof(a);
    getpeername(e.fd, (void *) &a, &l);
    CHECK("getpeername", is(&a, far) && port_of(&a) == 5555, 1);
    CHECK("recv", get(e.fd, b, sizeof(b), 2000), 7);
    CHECK("send", send(e.fd, "reply", 5, 0), 5);
    CHECK("heard", next(&e, &s, 2000) == ACK && s.len == 5 && !memcmp(s.data, "reply", 5), 1);
    tell(&e, RST, NULL);
    usleep(50000);
    CHECK("reset", get(e.fd, b, sizeof(b), 2000), -ECONNRESET);
    close(e.fd);
    // Gone before it was accepted: it is accepted all the same.
    say(5556, 880, SYN, 0x30000000, 0, NULL, 0);
    CHECK("another", hear_flags(&s, SYN | ACK, 2000), 1);
    e = (struct end) {.dport = 5556, .port = 880, .seq = 0x30000001, .ack = s.seq + 1};
    tell(&e, 0, NULL);
    tell(&e, FIN, "gone");
    events(ls, 2000);
    usleep(50000);
    l = sizeof(a);
    e.fd = accept(ls, (void *) &a, &l);
    CHECK("accept", e.fd >= 0 && is(&a, far) && port_of(&a) == 5556, 1);
    CHECK("recv", get(e.fd, b, sizeof(b), 2000), 4);
    CHECK("recv, the end", get(e.fd, b, sizeof(b), 2000), 0);
    close(e.fd);
    CHECK("a FIN", next(&e, &s, 2000) & FIN, FIN);
    tell(&e, 0, NULL);
    close(ls);
    say(5557, 880, SYN, 0x40000000, 0, NULL, 0);
    CHECK("nobody listens any more", hear_flags(&s, RST | ACK, 2000), 1);

    // A megabyte each way, no more at a time than there is room for.
    part = "a megabyte";
    e = made(SOCK_NONBLOCK);
    static char big[1 << 20], back[1 << 20];
    for (int i = 0; i < (int) sizeof(big); i++)
        big[i] = (char) (i * 7 + (i >> 9));
    long wrote = 0, heard = 0;
    int wrong = 0, idle = 0;
    while (heard < (long) sizeof(big) && idle < 40) {
        while (wrote < (long) sizeof(big)) {
            long n = send(e.fd, big + wrote, sizeof(big) - wrote, 0);
            if (n <= 0) break;
            wrote += n;
        }
        if (!hear(&s, 50)) { idle++; continue; }
        if (s.len == 0 || s.sport != e.port) continue;
        idle = 0;
        if (s.seq == e.ack) {
            wrong |= memcmp(s.data, big + heard, s.len);
            heard += s.len;
            e.ack += s.len;
        }
        if (s.len > 1400) wrong |= 2;
        tell(&e, 0, NULL);
    }
    CHECK("out", heard == (long) sizeof(big) && !wrong, 1);
    long said = 0, acked = 0, read_ = 0;
    uint32_t base = e.seq;
    idle = 0;
    while (read_ < (long) sizeof(big) && idle < 200) {
        while (said < (long) sizeof(big) && said - acked + 1400 <= (long) e.window) {
            int n = sizeof(big) - said < 1400 ? (int) (sizeof(big) - said) : 1400;
            say(e.dport, e.port, ACK, base + (uint32_t) said, e.ack, big + said, n);
            said += n;
        }
        long n = recv(e.fd, back + read_, sizeof(back) - read_, 0);
        if (n > 0) read_ += n, idle = 0; else idle++;
        while (hear(&s, n > 0 ? 0 : 5))
            if (s.sport == e.port && (s.flags & ACK)) {
                acked = (int32_t) (s.ack - base);
                e.window = s.window << e.scale;
            }
    }
    CHECK("in", read_ == (long) sizeof(big) && !memcmp(big, back, sizeof(big)), 1);
    e.seq = base + (uint32_t) said;
    if (vnet) {
        part = "many segments in one";
        for (int i = 0; i < 3; i++) {
            tell_much(&e, big + i * 60000, i == 2 ? 30000 : 60000);
            readable(e.fd);
            CHECK("poll", events(e.fd, 2000), POLLIN | POLLOUT);
            long want = i == 2 ? 30000 : 60000, n = 0;
            for (long m; n < want && (m = get(e.fd, back + n, want - n, 1000)) > 0;)
                n += m;
            CHECK("recv", n == want && !memcmp(back, big + i * 60000, want), 1);
        }
        while (hear(&s, 20))
            ;
        part = "a virtio header";
        struct { struct virtio h; uint8_t p[20]; } odd = {.p = {v6 ? 0x60 : 0x45}};
        odd.h = (struct virtio) {.type = 1};
        CHECK("segments of no size", ERR(write(tun, &odd, 30)), -EINVAL);
        odd.h = (struct virtio) {.type = 2, .size = 1000};
        CHECK("of an unknown kind", ERR(write(tun, &odd, 30)), -EINVAL);
        odd.h = (struct virtio) {.header = 21};
        CHECK("headers beyond the end", ERR(write(tun, &odd, 30)), -EINVAL);
        odd.h = (struct virtio) {.flags = 1, .start = 10, .offset = 9};
        CHECK("a sum beyond the end", ERR(write(tun, &odd, 30)), -EINVAL);
        CHECK("shorter than the header", ERR(write(tun, &odd, 9)), -EINVAL);
    }
    tell(&e, RST, NULL);
    close(e.fd);

    // UDP: an answer, and nobody there.
    part = "UDP";
    fd = sock(SOCK_DGRAM | SOCK_NONBLOCK);
    CHECK("connect", dial(fd, 53), 0);
    CHECK("send", send(fd, "query", 5, 0), 5);
    CHECK("heard", hear_dgram(&s) && s.dport == 53 && s.len == 5, 1);
    unreachable(v6 ? 4 : 3);
    CHECK("poll", events(fd, 2000), POLLOUT | POLLERR);
    CHECK("recv", get(fd, b, sizeof(b), 0), -ECONNREFUSED);
    CHECK("recv again", get(fd, b, sizeof(b), 0), -EAGAIN);
    CHECK("send", send(fd, "query", 5, 0), 5);
    CHECK("heard again", hear_dgram(&s), 1);
    unreachable(v6 ? 4 : 3);
    events(fd, 0);
    usleep(50000);
    CHECK("send says it", send(fd, "query", 5, 0) < 0 ? -errno : 0, -ECONNREFUSED);
    close(fd);

    // How far it may go is the program's to say.
    part = "hop limit";
    const int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP, option = v6 ? IPV6_UNICAST_HOPS : IP_TTL;
    for (int tcp = 0; tcp < 2; tcp++) {
        fd = sock((tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK);
        int hops = 7;
        CHECK("set", ERR(setsockopt(fd, level, option, &hops, sizeof(hops))), 0);
        hops = 0;
        l = sizeof(hops);
        CHECK("get", ERR(getsockopt(fd, level, option, &hops, &l)), 0);
        CHECK("got", hops, 7);
        dial(fd, PORT);
        if (!tcp)
            send(fd, "far", 3, 0);
        CHECK("heard", tcp ? hear_flags(&s, SYN, 2000) : hear_dgram(&s), 1);
        CHECK("in the packet", in[v6 ? 7 : 8], 7);
        if (tcp)
            say(PORT, s.sport, RST | ACK, 0, s.seq + 1, NULL, 0);
        close(fd);
    }
}

static int run(int own) {
    alarm(50);
    if (own && unshare(CLONE_NEWNET) < 0) {
        printf("%s: SKIP: no network namespace: %s\n", NAME, strerror(errno));
        return 77;
    }
    vnet = own ? 0 : 10;
    where = own ? "" : "the first namespace: ";
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    tun = open("/dev/net/tun", O_RDWR);
    r.ifr_flags = IFF_TUN | IFF_NO_PI | (vnet ? IFF_VNET_HDR : 0);
    strcpy(r.ifr_name, "t0");
    if (tun < 0 || ioctl(tun, TUNSETIFF, &r) < 0) {
        printf("%s: no tun: %s\n", NAME, strerror(errno));
        return 1;
    }
    // Two addresses, by the old calls: no program is needed for it.
    int s4 = socket(AF_INET, SOCK_DGRAM, 0), s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in *sin = (void *) &r.ifr_addr;
    memset(&r.ifr_ifru, 0, sizeof(r.ifr_ifru));
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, "10.9.0.1", &sin->sin_addr);
    CHECK("SIOCSIFADDR", ERR(ioctl(s4, SIOCSIFADDR, &r)), 0);
    inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
    CHECK("SIOCSIFNETMASK", ERR(ioctl(s4, SIOCSIFNETMASK, &r)), 0);
    memset(&r.ifr_ifru, 0, sizeof(r.ifr_ifru));
    r.ifr_flags = IFF_UP;
    CHECK("SIOCSIFFLAGS", ERR(ioctl(s4, SIOCSIFFLAGS, &r)), 0);
    memset(&r.ifr_ifru, 0, sizeof(r.ifr_ifru));
    CHECK("SIOCGIFINDEX", ERR(ioctl(s4, SIOCGIFINDEX, &r)), 0);
    struct { struct in6_addr addr; uint32_t prefix; int index; } six = {.prefix = 64, .index = r.ifr_ifindex};
    inet_pton(AF_INET6, "fd09::1", &six.addr);
    CHECK("SIOCSIFADDR, IPv6", ERR(ioctl(s6, SIOCSIFADDR, &six)), 0);
    usleep(100000);

    inet_pton(AF_INET, "10.9.0.1", here);
    inet_pton(AF_INET, "10.9.0.2", far);
    tests();
    v6 = 1;
    inet_pton(AF_INET6, "fd09::1", here);
    inet_pton(AF_INET6, "fd09::2", far);
    tests();
    // A link with no IPv6 has none of its addresses, and is given none.
    part = "disable_ipv6";
    static const char off[] = "/proc/sys/net/ipv6/conf/t0/disable_ipv6";
    int f = open(off, O_WRONLY), fd = sock(SOCK_DGRAM);
    struct sockaddr_storage a;
    socklen_t l = name(&a, here, 0);
    CHECK("write", ERR(write(f, "1", 1)), 0);
    CHECK("bind", ERR(bind(fd, (void *) &a, l)), -EADDRNOTAVAIL);
    CHECK("SIOCSIFADDR", ERR(ioctl(s6, SIOCSIFADDR, &six)), -EACCES);
    CHECK("write 0", ERR(pwrite(f, "0", 1, 0)), 0);
    CHECK("SIOCSIFADDR", ERR(ioctl(s6, SIOCSIFADDR, &six)), 0);
    return bad != 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int res = 0;
    for (int own = 1; own >= 0 && res != 77; own--) {
        if (argc > 1 && atoi(argv[1]) != own)
            continue;
        pid_t pid = fork();
        if (pid == 0)
            exit(run(own));
        int status = 0;
        waitpid(pid, &status, 0);
        res = WIFEXITED(status) && res == 0 ? WEXITSTATUS(status) : res ? res : 1;
    }
    if (res == 0)
        printf("%s: PASS\n", NAME);
    return res;
}
